//go:build openbsd || linux || freebsd || netbsd || dragonfly || illumos || plan9

package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	awsconfig "github.com/aws/aws-sdk-go-v2/config"
	"github.com/aws/aws-sdk-go-v2/credentials"
	"github.com/aws/aws-sdk-go-v2/feature/s3/manager"
	"github.com/aws/aws-sdk-go-v2/service/s3"
	"github.com/aws/aws-sdk-go-v2/service/s3/types"
	"github.com/aws/smithy-go"
)

const (
	DefaultUploadPartSize    = 16 * 1024 * 1024 // 16 MiB multipart chunks
	DefaultUploadConcurrency = 3
)

// S3Store manages S3 streaming transfers, catalog fetches, and Glacier Deep Archive thaws
// inside the canonical "kerr/" target namespace prefix.
type S3Store struct {
	slot         int
	client       *s3.Client
	uploader     *manager.Uploader
	bucket       string
	region       string
	archiveClass types.StorageClass
}

var _ TargetStore = (*S3Store)(nil)

func s3NamespacePrefix() string {
	return TargetStorageNamespace + "/"
}

func s3ObjectKey(key string) (string, error) {
	_, cleanKey, err := cleanStoreRelKey(key)
	if err != nil {
		return "", err
	}
	return TargetStorageNamespace + "/" + cleanKey, nil
}

func s3ClientPrefix(client string) (string, error) {
	c := strings.Trim(strings.TrimSpace(client), "/")
	if c == "" {
		return s3NamespacePrefix(), nil
	}
	if strings.ContainsAny(c, "/\\\x00\r\n") || c == "." || c == ".." {
		return "", fmt.Errorf("invalid client identifier %q", client)
	}
	return TargetStorageNamespace + "/" + c + "/", nil
}

func stripS3NamespacePrefix(rawKey string) (string, bool) {
	trimmed := strings.TrimSpace(rawKey)
	if strings.HasSuffix(trimmed, "/") {
		return "", false
	}
	clean := strings.TrimLeft(trimmed, "/")
	ns := s3NamespacePrefix()
	if !strings.HasPrefix(clean, ns) {
		return "", false
	}
	rel := strings.TrimLeft(strings.TrimPrefix(clean, ns), "/")
	if _, cleanRel, err := cleanStoreRelKey(rel); err == nil {
		return cleanRel, true
	}
	return "", false
}

// NewS3TargetStore constructs an AWS S3 TargetStore from a TargetConfig slot.
func NewS3TargetStore(ctx context.Context, slot int, t TargetConfig) (*S3Store, error) {
	if err := t.Validate(); err != nil {
		return nil, err
	}
	region := strings.TrimSpace(t.Region)
	if region == "" {
		region = defaultAWSRegion()
	}

	var loadOpts []func(*awsconfig.LoadOptions) error
	loadOpts = append([]func(*awsconfig.LoadOptions) error(nil), awsconfig.WithRegion(region))

	if prof := strings.TrimSpace(t.AWSProfile); prof != "" {
		loadOpts = append(loadOpts, awsconfig.WithSharedConfigProfile(prof))
	}
	if ak := strings.TrimSpace(t.AccessKeyID); ak != "" && strings.TrimSpace(t.SecretAccessKey) != "" {
		provider := credentials.NewStaticCredentialsProvider(ak, strings.TrimSpace(t.SecretAccessKey), "")
		loadOpts = append(loadOpts, awsconfig.WithCredentialsProvider(provider))
	}

	awsCfg, err := awsconfig.LoadDefaultConfig(ctx, loadOpts...)
	if err != nil {
		return nil, fmt.Errorf("load AWS configuration: %w", err)
	}

	endpoint := strings.TrimSpace(t.Endpoint)
	forcePath := t.ForcePathStyle
	s3Client := s3.NewFromConfig(awsCfg, func(o *s3.Options) {
		if endpoint != "" {
			o.BaseEndpoint = aws.String(endpoint)
		}
		o.UsePathStyle = forcePath
	})

	uploader := manager.NewUploader(s3Client, func(u *manager.Uploader) {
		u.PartSize = DefaultUploadPartSize
		u.Concurrency = DefaultUploadConcurrency
		u.LeavePartsOnError = false
	})

	return &S3Store{
		slot:         slot,
		client:       s3Client,
		uploader:     uploader,
		bucket:       strings.TrimSpace(t.Bucket),
		region:       region,
		archiveClass: types.StorageClassDeepArchive,
	}, nil
}

func (s *S3Store) Slot() int          { return s.slot }
func (s *S3Store) Driver() string     { return TargetTypeS3 }
func (s *S3Store) BucketName() string { return s.bucket }

func (s *S3Store) DisplayURI(client string) string {
	c := strings.Trim(strings.TrimSpace(client), "/")
	if c != "" {
		return fmt.Sprintf("s3://%s/%s/%s/", s.bucket, TargetStorageNamespace, c)
	}
	return fmt.Sprintf("s3://%s/%s/", s.bucket, TargetStorageNamespace)
}

func isArchiveStorageClass(sc string) bool {
	up := strings.ToUpper(strings.TrimSpace(sc))
	return up == "DEEP_ARCHIVE" || up == "GLACIER"
}

// ProbeReadiness performs a lightweight bounded ListObjectsV2 check (MaxKeys=16, zero object downloads)
// to classify S3 reachability and distinguish hot/non-archive S3 stores (Rank 1) from Glacier/Deep Archive tiers (Rank 2).
func (s *S3Store) ProbeReadiness(ctx context.Context, client string) (int, error) {
	probeCtx, cancel := context.WithTimeout(ctx, DefaultTargetProbeTimeout)
	defer cancel()

	prefix, err := s3ClientPrefix(client)
	if err != nil {
		return TargetRankUnreachable, err
	}
	out, err := s.client.ListObjectsV2(probeCtx, &s3.ListObjectsV2Input{
		Bucket:  aws.String(s.bucket),
		Prefix:  aws.String(prefix),
		MaxKeys: aws.Int32(16),
	})
	if err != nil {
		return TargetRankUnreachable, fmt.Errorf("S3 readiness probe on s3://%s/%s failed: %w", s.bucket, prefix, err)
	}

	sawArchiveData := false
	for _, obj := range out.Contents {
		key := aws.ToString(obj.Key)
		if !strings.HasSuffix(key, ".zst.dat") || strings.HasSuffix(key, "_list.zst.dat") {
			continue
		}
		sc := string(obj.StorageClass)
		if sc == "" {
			sc = "STANDARD"
		}
		if !isArchiveStorageClass(sc) {
			return TargetRankReadyHot, nil
		}
		sawArchiveData = true
	}
	if sawArchiveData {
		return TargetRankReadyArchive, nil
	}

	configuredClass := string(s.archiveClass)
	if configuredClass == "" {
		configuredClass = string(types.StorageClassDeepArchive)
	}
	if isArchiveStorageClass(configuredClass) {
		return TargetRankReadyArchive, nil
	}
	return TargetRankReadyHot, nil
}

// ParseRestoreHeader evaluates S3 StorageClass and x-amz-restore header into READY, THAWING, or FROZEN.
func ParseRestoreHeader(storageClass, restoreHdr string) (string, time.Time) {
	sc := strings.ToUpper(strings.TrimSpace(storageClass))
	if sc == "" {
		sc = "STANDARD"
	}
	if !isArchiveStorageClass(sc) {
		return GlacierReady, time.Time{}
	}

	hdr := strings.TrimSpace(restoreHdr)
	if hdr == "" {
		return GlacierFrozen, time.Time{}
	}
	if strings.Contains(hdr, `ongoing-request="true"`) {
		return GlacierThawing, time.Time{}
	}
	if strings.Contains(hdr, `ongoing-request="false"`) {
		var expiry time.Time
		const marker = `expiry-date="`
		if idx := strings.Index(hdr, marker); idx != -1 {
			rem := hdr[idx+len(marker):]
			if end := strings.IndexByte(rem, '"'); end > 0 {
				rawTS := rem[:end]
				if t, err := http.ParseTime(rawTS); err == nil {
					expiry = t
				} else if t, err := time.Parse(time.RFC1123Z, rawTS); err == nil {
					expiry = t
				}
			}
		}
		if !expiry.IsZero() && time.Now().After(expiry) {
			return GlacierFrozen, expiry
		}
		return GlacierReady, expiry
	}
	return GlacierFrozen, time.Time{}
}

// TestConnection verifies bucket reachability and read permissions on "kerr/<client>/".
func (s *S3Store) TestConnection(ctx context.Context, clientPrefix string) error {
	prefix, err := s3ClientPrefix(clientPrefix)
	if err != nil {
		return err
	}
	_, err = s.client.ListObjectsV2(ctx, &s3.ListObjectsV2Input{
		Bucket:  aws.String(s.bucket),
		Prefix:  aws.String(prefix),
		MaxKeys: aws.Int32(1),
	})
	if err != nil {
		return fmt.Errorf("S3 ListObjectsV2 check on s3://%s/%s failed: %w", s.bucket, prefix, err)
	}
	return nil
}

// PutStandardBytes uploads an in-memory object (catalog or HMAC record) to S3 STANDARD under "kerr/".
func (s *S3Store) PutStandardBytes(ctx context.Context, key string, data []byte) error {
	s3Key, err := s3ObjectKey(key)
	if err != nil {
		return err
	}
	_, err = s.client.PutObject(ctx, &s3.PutObjectInput{
		Bucket:        aws.String(s.bucket),
		Key:           aws.String(s3Key),
		Body:          bytes.NewReader(data),
		ContentLength: aws.Int64(int64(len(data))),
		StorageClass:  types.StorageClassStandard,
	})
	if err != nil {
		return fmt.Errorf("put S3 STANDARD object %s: %w", s3Key, err)
	}
	return nil
}

// PutMetadataBytes satisfies TargetStore by storing catalogs and HMAC records in S3 STANDARD.
func (s *S3Store) PutMetadataBytes(ctx context.Context, key string, data []byte) error {
	return s.PutStandardBytes(ctx, key, data)
}

// UploadDeepArchiveStream streams an arbitrary-length encrypted dump reader to S3 DEEP_ARCHIVE under "kerr/".
func (s *S3Store) UploadDeepArchiveStream(ctx context.Context, key string, body io.Reader) error {
	s3Key, err := s3ObjectKey(key)
	if err != nil {
		return err
	}
	sc := s.archiveClass
	if sc == "" {
		sc = types.StorageClassDeepArchive
	}
	_, err = s.uploader.Upload(ctx, &s3.PutObjectInput{
		Bucket:       aws.String(s.bucket),
		Key:          aws.String(s3Key),
		Body:         body,
		StorageClass: sc,
	})
	if err != nil {
		return fmt.Errorf("multipart upload S3 %s %s: %w", sc, s3Key, err)
	}
	return nil
}

// UploadArchiveStream satisfies TargetStore by streaming encrypted dump archives to S3 DEEP_ARCHIVE.
func (s *S3Store) UploadArchiveStream(ctx context.Context, key string, body io.Reader) error {
	return s.UploadDeepArchiveStream(ctx, key, body)
}

// GetBytes downloads an S3 object under "kerr/" into memory, bounded by maxBytes.
func (s *S3Store) GetBytes(ctx context.Context, key string, maxBytes int64) ([]byte, error) {
	s3Key, err := s3ObjectKey(key)
	if err != nil {
		return nil, err
	}
	out, err := s.client.GetObject(ctx, &s3.GetObjectInput{
		Bucket: aws.String(s.bucket),
		Key:    aws.String(s3Key),
	})
	if err != nil {
		return nil, fmt.Errorf("get S3 object %s: %w", s3Key, err)
	}
	defer out.Body.Close()

	var r io.Reader = out.Body
	if maxBytes > 0 {
		r = io.LimitReader(out.Body, maxBytes+1)
	}
	buf, err := io.ReadAll(r)
	if err != nil {
		return nil, fmt.Errorf("read S3 object %s: %w", s3Key, err)
	}
	if maxBytes > 0 && int64(len(buf)) > maxBytes {
		return nil, fmt.Errorf("S3 object %s exceeds maximum size (%d bytes)", s3Key, maxBytes)
	}
	return buf, nil
}

// OpenStream opens a streaming S3 reader under "kerr/" and returns its content length.
func (s *S3Store) OpenStream(ctx context.Context, key string) (io.ReadCloser, int64, error) {
	s3Key, err := s3ObjectKey(key)
	if err != nil {
		return nil, 0, err
	}
	out, err := s.client.GetObject(ctx, &s3.GetObjectInput{
		Bucket: aws.String(s.bucket),
		Key:    aws.String(s3Key),
	})
	if err != nil {
		return nil, 0, fmt.Errorf("open S3 stream %s: %w", s3Key, err)
	}
	return out.Body, aws.ToInt64(out.ContentLength), nil
}

// HeadStatus queries HeadObject under "kerr/" and parses accurate StorageClass and Glacier restore state.
func (s *S3Store) HeadStatus(ctx context.Context, key string) (*ObjectStatus, error) {
	_, cleanKey, err := cleanStoreRelKey(key)
	if err != nil {
		return nil, err
	}
	s3Key := TargetStorageNamespace + "/" + cleanKey

	out, err := s.client.HeadObject(ctx, &s3.HeadObjectInput{
		Bucket: aws.String(s.bucket),
		Key:    aws.String(s3Key),
	})
	if err != nil {
		return nil, fmt.Errorf("head S3 object %s: %w", s3Key, err)
	}

	sc := string(out.StorageClass)
	if sc == "" {
		sc = "STANDARD"
	}
	restoreHdr := aws.ToString(out.Restore)
	gState, expiry := ParseRestoreHeader(sc, restoreHdr)

	var modTime time.Time
	if out.LastModified != nil {
		modTime = out.LastModified.Local()
	}

	return &ObjectStatus{
		Key:           cleanKey,
		Size:          aws.ToInt64(out.ContentLength),
		StorageClass:  sc,
		LastModified:  modTime,
		GlacierState:  gState,
		RestoreHeader: restoreHdr,
		RestoreExpiry: expiry,
	}, nil
}

// RequestThaw initiates or checks an S3 Glacier / Deep Archive RestoreObject request under "kerr/".
func (s *S3Store) RequestThaw(ctx context.Context, key string, tier string, days int32) (string, error) {
	s3Key, err := s3ObjectKey(key)
	if err != nil {
		return GlacierUnknown, err
	}
	st, err := s.HeadStatus(ctx, key)
	if err != nil {
		return GlacierUnknown, err
	}
	if st.GlacierState == GlacierReady {
		return GlacierReady, nil
	}
	if st.GlacierState == GlacierThawing {
		return GlacierThawing, nil
	}

	if days <= 0 {
		days = DefaultRestoreDays
	}
	normTier := NormalizeTier(tier)

	_, err = s.client.RestoreObject(ctx, &s3.RestoreObjectInput{
		Bucket: aws.String(s.bucket),
		Key:    aws.String(s3Key),
		RestoreRequest: &types.RestoreRequest{
			Days: aws.Int32(days),
			GlacierJobParameters: &types.GlacierJobParameters{
				Tier: types.Tier(normTier),
			},
		},
	})
	if err != nil {
		var apiErr smithy.APIError
		if errors.As(err, &apiErr) && apiErr.ErrorCode() == "RestoreAlreadyInProgress" {
			return GlacierThawing, nil
		}
		return GlacierUnknown, fmt.Errorf("restore-object %s (tier %s): %w", s3Key, normTier, err)
	}
	return GlacierThawing, nil
}

// DeleteObject removes a single object under "kerr/" from S3.
func (s *S3Store) DeleteObject(ctx context.Context, key string) error {
	s3Key, err := s3ObjectKey(key)
	if err != nil {
		return err
	}
	_, err = s.client.DeleteObject(ctx, &s3.DeleteObjectInput{
		Bucket: aws.String(s.bucket),
		Key:    aws.String(s3Key),
	})
	if err != nil {
		return fmt.Errorf("delete S3 object %s: %w", s3Key, err)
	}
	return nil
}

// DeleteSnapshot removes all four objects associated with a snapshot (dump, dump HMAC, catalog, catalog HMAC).
func (s *S3Store) DeleteSnapshot(ctx context.Context, meta ArchiveMeta) error {
	keys := []string{meta.DataKey, meta.DataHMAC, meta.ListKey, meta.ListHMAC}
	var firstErr error
	for _, k := range keys {
		if err := s.DeleteObject(ctx, k); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	return firstErr
}

// ListClients enumerates "kerr/<client>/" prefixes in the configured S3 bucket.
func (s *S3Store) ListClients(ctx context.Context) ([]string, error) {
	nsPrefix := s3NamespacePrefix()
	paginator := s3.NewListObjectsV2Paginator(s.client, &s3.ListObjectsV2Input{
		Bucket:    aws.String(s.bucket),
		Prefix:    aws.String(nsPrefix),
		Delimiter: aws.String("/"),
	})
	seen := make(map[string]struct{})
	for paginator.HasMorePages() {
		page, err := paginator.NextPage(ctx)
		if err != nil {
			return nil, fmt.Errorf("list S3 client prefixes under s3://%s/%s: %w", s.bucket, nsPrefix, err)
		}
		for _, cp := range page.CommonPrefixes {
			rel := strings.TrimPrefix(aws.ToString(cp.Prefix), nsPrefix)
			p := strings.Trim(rel, "/")
			if p != "" && !strings.HasPrefix(p, "_") && !strings.Contains(p, "/") {
				seen[p] = struct{}{}
			}
		}
	}
	clients := make([]string, 0, len(seen))
	for c := range seen {
		clients = append(clients, c)
	}
	sort.Strings(clients)
	return clients, nil
}

// ListObjects lists all objects under "kerr/<client>/" filtered by storageClassFilter ("ALL", "STANDARD", "DEEP_ARCHIVE"),
// returning logical "<client>/<file>" keys.
func (s *S3Store) ListObjects(ctx context.Context, client string, storageClassFilter string) ([]ObjectStatus, error) {
	prefix, err := s3ClientPrefix(client)
	if err != nil {
		return nil, err
	}
	filter := strings.ToUpper(strings.TrimSpace(storageClassFilter))
	if filter == "" {
		filter = "ALL"
	}

	paginator := s3.NewListObjectsV2Paginator(s.client, &s3.ListObjectsV2Input{
		Bucket: aws.String(s.bucket),
		Prefix: aws.String(prefix),
	})

	var results []ObjectStatus
	for paginator.HasMorePages() {
		page, err := paginator.NextPage(ctx)
		if err != nil {
			return nil, fmt.Errorf("list S3 objects under %s: %w", prefix, err)
		}
		for _, obj := range page.Contents {
			relKey, ok := stripS3NamespacePrefix(aws.ToString(obj.Key))
			if !ok {
				continue
			}
			sc := string(obj.StorageClass)
			if sc == "" {
				sc = "STANDARD"
			}
			if filter != "ALL" && sc != filter {
				continue
			}
			gState := GlacierReady
			if isArchiveStorageClass(sc) {
				gState = GlacierFrozen
			}
			var modTime time.Time
			if obj.LastModified != nil {
				modTime = obj.LastModified.Local()
			}
			results = append(results, ObjectStatus{
				Key:          relKey,
				Size:         aws.ToInt64(obj.Size),
				StorageClass: sc,
				LastModified: modTime,
				GlacierState: gState,
			})
		}
	}

	sort.Slice(results, func(i, j int) bool {
		return results[i].Key < results[j].Key
	})
	return results, nil
}

// ListSnapshots aggregates raw S3 objects under "kerr/<client>/" into structured SnapshotRecords sorted newest-first.
func (s *S3Store) ListSnapshots(ctx context.Context, client string, knownMounts []MountInfo, probeRestore bool) ([]SnapshotRecord, error) {
	objs, err := s.ListObjects(ctx, client, "ALL")
	if err != nil {
		return nil, err
	}
	records := BuildSnapshotRecords(s.slot, s.DisplayURI(client), client, objs, knownMounts)
	if probeRestore && len(records) > 0 {
		s.RefreshSnapshotStates(ctx, records)
	}
	return records, nil
}

// RefreshSnapshotStates probes HeadObject with bounded concurrency on archive-class snapshots to detect active/completed thaws.
func (s *S3Store) RefreshSnapshotStates(ctx context.Context, records []SnapshotRecord) {
	const workers = 6
	jobs := make(chan int, len(records))
	for i := range records {
		if records[i].HasData && isArchiveStorageClass(records[i].DataClass) {
			jobs <- i
		}
	}
	close(jobs)

	var wg sync.WaitGroup
	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for idx := range jobs {
				if ctx.Err() != nil {
					return
				}
				st, err := s.HeadStatus(ctx, records[idx].Meta.DataKey)
				if err == nil {
					records[idx].GlacierState = st.GlacierState
					records[idx].RestoreExpiry = st.RestoreExpiry
				}
			}
		}()
	}
	wg.Wait()
}

// BucketIncompleteSummary inspects incomplete multipart uploads across "s3://<bucket>/kerr/"
// (catching stranded uploads under both active and retired host prefixes inside the Kerr namespace).
func (s *S3Store) BucketIncompleteSummary(ctx context.Context, staleAge time.Duration) (total int, stale int, oldest time.Time, err error) {
	now := time.Now()
	nsPrefix := s3NamespacePrefix()
	paginator := s3.NewListMultipartUploadsPaginator(s.client, &s3.ListMultipartUploadsInput{
		Bucket: aws.String(s.bucket),
		Prefix: aws.String(nsPrefix),
	})
	for paginator.HasMorePages() {
		page, pErr := paginator.NextPage(ctx)
		if pErr != nil {
			return 0, 0, time.Time{}, fmt.Errorf("list S3 multipart uploads on s3://%s/%s: %w", s.bucket, nsPrefix, pErr)
		}
		for _, up := range page.Uploads {
			rawKey := aws.ToString(up.Key)
			if _, ok := stripS3NamespacePrefix(rawKey); !ok || aws.ToString(up.UploadId) == "" {
				continue
			}
			total++
			if up.Initiated != nil {
				initTS := up.Initiated.Local()
				if oldest.IsZero() || initTS.Before(oldest) {
					oldest = initTS
				}
				if staleAge <= 0 || now.Sub(initTS) >= staleAge {
					stale++
				}
			}
		}
	}
	return total, stale, oldest, nil
}

func (s *S3Store) sumMultipartParts(ctx context.Context, s3Key, uploadID string) (int, int64, error) {
	paginator := s3.NewListPartsPaginator(s.client, &s3.ListPartsInput{
		Bucket:   aws.String(s.bucket),
		Key:      aws.String(s3Key),
		UploadId: aws.String(uploadID),
	})
	var partsCount int
	var bytesSum int64
	for paginator.HasMorePages() {
		page, err := paginator.NextPage(ctx)
		if err != nil {
			var apiErr smithy.APIError
			if errors.As(err, &apiErr) && apiErr.ErrorCode() == "NoSuchUpload" {
				return 0, 0, nil
			}
			return partsCount, bytesSum, err
		}
		partsCount += len(page.Parts)
		for _, p := range page.Parts {
			bytesSum += aws.ToInt64(p.Size)
		}
	}
	return partsCount, bytesSum, nil
}

// ListIncompleteUploads lists in-progress/orphaned S3 multipart uploads under "kerr/<client>/"
// (or across "kerr/" if client is empty), summing uploaded part counts and bytes.
func (s *S3Store) ListIncompleteUploads(ctx context.Context, client string) ([]IncompleteUpload, error) {
	prefix, err := s3ClientPrefix(client)
	if err != nil {
		return nil, err
	}
	in := &s3.ListMultipartUploadsInput{
		Bucket: aws.String(s.bucket),
		Prefix: aws.String(prefix),
	}

	paginator := s3.NewListMultipartUploadsPaginator(s.client, in)
	var results []IncompleteUpload
	for paginator.HasMorePages() {
		page, err := paginator.NextPage(ctx)
		if err != nil {
			return nil, fmt.Errorf("list S3 multipart uploads on s3://%s/%s: %w", s.bucket, prefix, err)
		}
		for _, up := range page.Uploads {
			rawKey := aws.ToString(up.Key)
			uid := aws.ToString(up.UploadId)
			relKey, ok := stripS3NamespacePrefix(rawKey)
			if !ok || uid == "" {
				continue
			}
			sc := string(up.StorageClass)
			if sc == "" {
				sc = "STANDARD"
			}
			var initTS time.Time
			if up.Initiated != nil {
				initTS = up.Initiated.Local()
			}
			parts, sz, pErr := s.sumMultipartParts(ctx, rawKey, uid)
			if pErr != nil && ctx.Err() != nil {
				return nil, ctx.Err()
			}
			results = append(results, IncompleteUpload{
				Key:          relKey,
				UploadID:     uid,
				StorageClass: sc,
				Initiated:    initTS,
				Parts:        parts,
				Size:         sz,
			})
		}
	}

	sort.Slice(results, func(i, j int) bool {
		if !results[i].Initiated.Equal(results[j].Initiated) {
			return results[i].Initiated.Before(results[j].Initiated)
		}
		if results[i].Key != results[j].Key {
			return results[i].Key < results[j].Key
		}
		return results[i].UploadID < results[j].UploadID
	})
	return results, nil
}

func (s *S3Store) abortSingleMultipart(ctx context.Context, key, uploadID string) error {
	s3Key, err := s3ObjectKey(key)
	if err != nil {
		return err
	}
	isNoSuchUpload := func(err error) bool {
		var apiErr smithy.APIError
		return errors.As(err, &apiErr) && apiErr.ErrorCode() == "NoSuchUpload"
	}

	_, err = s.client.AbortMultipartUpload(ctx, &s3.AbortMultipartUploadInput{
		Bucket:   aws.String(s.bucket),
		Key:      aws.String(s3Key),
		UploadId: aws.String(uploadID),
	})
	if err != nil && !isNoSuchUpload(err) {
		return fmt.Errorf("abort S3 multipart upload %s (%s): %w", s3Key, uploadID, err)
	}

	// Verify zero straggler parts remain per AWS S3 AbortMultipartUpload consistency guidance.
	lpOut, lpErr := s.client.ListParts(ctx, &s3.ListPartsInput{
		Bucket:   aws.String(s.bucket),
		Key:      aws.String(s3Key),
		UploadId: aws.String(uploadID),
		MaxParts: aws.Int32(1),
	})
	if lpErr == nil && len(lpOut.Parts) > 0 {
		_, err2 := s.client.AbortMultipartUpload(ctx, &s3.AbortMultipartUploadInput{
			Bucket:   aws.String(s.bucket),
			Key:      aws.String(s3Key),
			UploadId: aws.String(uploadID),
		})
		if err2 != nil && !isNoSuchUpload(err2) {
			return fmt.Errorf("re-abort S3 multipart upload %s (%s): %w", s3Key, uploadID, err2)
		}
	}
	return nil
}

// PruneIncompleteUploads aborts S3 multipart uploads under "kerr/<client>/" whose Initiated timestamp is at least minAge old.
func (s *S3Store) PruneIncompleteUploads(ctx context.Context, client string, minAge time.Duration) ([]IncompleteUpload, error) {
	uploads, err := s.ListIncompleteUploads(ctx, client)
	if err != nil {
		return nil, err
	}
	now := time.Now()
	var reaped []IncompleteUpload
	var firstErr error
	for _, u := range uploads {
		if minAge > 0 && (u.Initiated.IsZero() || now.Sub(u.Initiated) < minAge) {
			continue
		}
		if aErr := s.abortSingleMultipart(ctx, u.Key, u.UploadID); aErr != nil {
			if firstErr == nil {
				firstErr = aErr
			}
			continue
		}
		reaped = append(reaped, u)
	}
	return reaped, firstErr
}
