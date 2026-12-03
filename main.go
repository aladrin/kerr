//go:build openbsd || linux || freebsd || netbsd || dragonfly || illumos

package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"golang.org/x/sys/unix"
)

var cliSpinnerFrames = [4]byte{'|', '/', '-', '\\'}

func isTerminal(f *os.File) bool {
	if f == nil {
		return false
	}
	_, err := getTermios(int(f.Fd()))
	return err == nil
}

func cliTermCols(f *os.File) int {
	if f != nil {
		if ws, err := unix.IoctlGetWinsize(int(f.Fd()), unix.TIOCGWINSZ); err == nil && ws.Col > 0 {
			return int(ws.Col)
		}
	}
	if envCols := strings.TrimSpace(os.Getenv("COLUMNS")); envCols != "" {
		if n, err := strconv.Atoi(envCols); err == nil && n > 0 {
			return n
		}
	}
	return 80
}

func cliClampASCII(s string, maxCols int) string {
	if maxCols <= 0 {
		return ""
	}
	var b strings.Builder
	b.Grow(len(s))
	for i := 0; i < len(s); i++ {
		ch := s[i]
		switch {
		case ch == '\t' || ch == '\r' || ch == '\n':
			b.WriteByte(' ')
		case ch >= 0x20 && ch <= 0x7e:
			b.WriteByte(ch)
		default:
			b.WriteByte('?')
		}
	}
	clean := b.String()
	if len(clean) <= maxCols {
		return clean
	}
	if maxCols > 3 {
		return clean[:maxCols-3] + "..."
	}
	return clean[:maxCols]
}

func cliRenderBar(pct float64, innerWidth int) string {
	if innerWidth < 1 {
		innerWidth = 1
	}
	if pct < 0 {
		pct = 0
	}
	if pct > 100 {
		pct = 100
	}
	var b strings.Builder
	b.Grow(innerWidth + 2)
	b.WriteByte('[')
	if pct >= 100.0 {
		for i := 0; i < innerWidth; i++ {
			b.WriteByte('=')
		}
		b.WriteByte(']')
		return b.String()
	}
	filled := int((pct / 100.0) * float64(innerWidth))
	if filled >= innerWidth {
		filled = innerWidth - 1
	}
	for i := 0; i < filled; i++ {
		b.WriteByte('=')
	}
	if pct > 0 {
		b.WriteByte('>')
		for i := filled + 1; i < innerWidth; i++ {
			b.WriteByte(' ')
		}
	} else {
		for i := filled; i < innerWidth; i++ {
			b.WriteByte(' ')
		}
	}
	b.WriteByte(']')
	return b.String()
}

func cliPulseBar(tick int, innerWidth int) string {
	if innerWidth < 4 {
		ch := cliSpinnerFrames[tick%len(cliSpinnerFrames)]
		return "[" + string(ch) + "]"
	}
	shuttle := "<==>"
	if innerWidth < 8 {
		shuttle = "=="
	}
	span := innerWidth - len(shuttle)
	var pos int
	if span > 0 {
		cycle := span * 2
		step := tick % cycle
		if step <= span {
			pos = step
		} else {
			pos = cycle - step
		}
	}
	var b strings.Builder
	b.Grow(innerWidth + 2)
	b.WriteByte('[')
	for i := 0; i < pos; i++ {
		b.WriteByte(' ')
	}
	b.WriteString(shuttle)
	for i := pos + len(shuttle); i < innerWidth; i++ {
		b.WriteByte(' ')
	}
	b.WriteByte(']')
	return b.String()
}

func cliFormatETA(seconds float64) string {
	if seconds <= 0.5 {
		return "<1s"
	}
	sec := int64(seconds + 0.5)
	switch {
	case sec < 60:
		return fmt.Sprintf("%ds", sec)
	case sec < 3600:
		return fmt.Sprintf("%dm%02ds", sec/60, sec%60)
	case sec < 86400:
		return fmt.Sprintf("%dh%02dm", sec/3600, (sec%3600)/60)
	default:
		return fmt.Sprintf("%dd%02dh", sec/86400, (sec%86400)/3600)
	}
}

func cliParseStreamingPhase(phase string) (medTag, shortTag, levelTag string, ok bool) {
	if !strings.HasPrefix(phase, "Streaming ") {
		return "", "", "", false
	}
	rest := strings.TrimPrefix(phase, "Streaming ")
	parts := strings.Split(rest, " -> ")
	head := strings.TrimSpace(parts[0])
	targets := ""
	if len(parts) > 1 {
		targets = strings.TrimSpace(parts[len(parts)-1])
	}

	driver := head
	lvl := "DUMP"
	if lIdx := strings.IndexByte(head, '('); lIdx != -1 {
		if rIdx := strings.IndexByte(head[lIdx:], ')'); rIdx > 1 {
			lvl = strings.TrimSpace(head[lIdx+1 : lIdx+rIdx])
			driver = strings.TrimSpace(head[:lIdx])
		}
	}
	driver = strings.TrimPrefix(driver, "linux-")
	driver = strings.TrimPrefix(driver, "openbsd-")
	driver = strings.TrimPrefix(driver, "freebsd-")
	driver = strings.TrimPrefix(driver, "netbsd-")
	driver = strings.TrimPrefix(driver, "dragonfly-")
	driver = strings.TrimPrefix(driver, "illumos-")

	levelTag = lvl
	if targets != "" {
		shortTag = lvl + " " + targets
	} else {
		shortTag = lvl
	}
	if driver != "" && targets != "" {
		medTag = driver + " " + lvl + " " + targets
	} else {
		medTag = shortTag
	}
	return medTag, shortTag, levelTag, true
}

func cliFitBarLine(prefix, pctPart, metrics string, pct float64, determinate bool, tick, minBar, maxBar, maxCols int) (string, bool) {
	prefixPart := ""
	if prefix != "" {
		prefixPart = prefix + " "
	}
	var rightPart string
	switch {
	case pctPart != "" && metrics != "":
		rightPart = " " + pctPart + "  " + metrics
	case pctPart != "":
		rightPart = " " + pctPart
	case metrics != "":
		rightPart = "  " + metrics
	}

	barInner := maxCols - (len(prefixPart) + 2 + len(rightPart))
	if barInner < minBar {
		return "", false
	}
	if barInner > maxBar {
		barInner = maxBar
	}

	var bar string
	if determinate {
		bar = cliRenderBar(pct, barInner)
	} else {
		bar = cliPulseBar(tick, barInner)
	}
	return prefixPart + bar + rightPart, true
}

func cliFormatDumpProgress(p DumpProgress, tick, cols int) string {
	maxCols := max(1, cols-1)

	if strings.HasPrefix(p.Phase, "Uploading authenticated catalog") {
		rawStr := FormatBytes(p.RawBytes)
		encStr := FormatBytes(p.CipherBytes)
		candidates := [][2]string{
			{"CATALOG", fmt.Sprintf("%s  raw:%s  enc:%s  files:%d", p.Phase, rawStr, encStr, p.CatalogCount)},
			{"CATALOG", fmt.Sprintf("%s  files:%d", p.Phase, p.CatalogCount)},
			{"", p.Phase},
		}
		for _, c := range candidates {
			if line, ok := cliFitBarLine(c[0], "100.0%", c[1], 100.0, true, tick, 10, 28, maxCols); ok {
				return cliClampASCII(line, maxCols)
			}
		}
		return cliClampASCII("100.0% "+p.Phase, maxCols)
	}

	medTag, shortTag, levelTag, isStream := cliParseStreamingPhase(p.Phase)
	if !isStream {
		spin := cliSpinnerFrames[tick%len(cliSpinnerFrames)]
		return cliClampASCII(fmt.Sprintf("[%c] %s", spin, p.Phase), maxCols)
	}

	rawStr := FormatBytes(p.RawBytes)
	encStr := FormatBytes(p.CipherBytes)
	rateStr := fmt.Sprintf("%.2f MiB/s", p.SpeedBPS/1048576.0)

	if p.EstRawBytes <= 0 {
		candidates := [][2]string{
			{medTag, fmt.Sprintf("raw:%s  enc:%s  %s  files:%d", rawStr, encStr, rateStr, p.CatalogCount)},
			{shortTag, fmt.Sprintf("raw:%s  enc:%s  %s", rawStr, encStr, rateStr)},
			{levelTag, fmt.Sprintf("%s  %s", rawStr, rateStr)},
		}
		for _, c := range candidates {
			if line, ok := cliFitBarLine(c[0], "", c[1], 0, false, tick, 10, 28, maxCols); ok {
				return cliClampASCII(line, maxCols)
			}
		}
		return cliClampASCII(fmt.Sprintf("%s %s %s", levelTag, rawStr, rateStr), maxCols)
	}

	estStr := FormatBytes(p.EstRawBytes)
	var pct float64
	var tailStr string
	if p.RawBytes >= p.EstRawBytes {
		pct = 99.9
		tailStr = "flushing"
	} else {
		pct = float64(p.RawBytes) * 100.0 / float64(p.EstRawBytes)
		if pct > 99.9 {
			pct = 99.9
		}
		if p.SpeedBPS > 1024 {
			tailStr = "ETA " + cliFormatETA(float64(p.EstRawBytes-p.RawBytes)/p.SpeedBPS)
		} else {
			tailStr = "ETA --:--"
		}
	}
	pctPart := fmt.Sprintf("%5.1f%%", pct)

	candidates := [][2]string{
		{medTag, fmt.Sprintf("%s/%s  enc:%s  %s  %s", rawStr, estStr, encStr, rateStr, tailStr)},
		{shortTag, fmt.Sprintf("%s/%s  enc:%s  %s  %s", rawStr, estStr, encStr, rateStr, tailStr)},
		{shortTag, fmt.Sprintf("%s/%s  %s  %s", rawStr, estStr, rateStr, tailStr)},
		{levelTag, fmt.Sprintf("%s/%s  %s  %s", rawStr, estStr, rateStr, tailStr)},
		{levelTag, fmt.Sprintf("%s  %s  %s", rawStr, rateStr, tailStr)},
		{levelTag, fmt.Sprintf("%s  %s", rawStr, rateStr)},
		{"", rawStr},
	}
	for _, c := range candidates {
		if line, ok := cliFitBarLine(c[0], pctPart, c[1], pct, true, tick, 10, 32, maxCols); ok {
			return cliClampASCII(line, maxCols)
		}
	}
	return cliClampASCII(fmt.Sprintf("%s %s %s", levelTag, pctPart, rawStr), maxCols)
}

func cliFormatRestoreProgress(j RestoreJob, tick, cols int) string {
	maxCols := max(1, cols-1)
	if j.Status == JobVerifying || j.Status == JobCommitting {
		if line, ok := cliFitBarLine(j.Status, "100.0%", j.Message, 100.0, true, tick, 10, 28, maxCols); ok {
			return cliClampASCII(line, maxCols)
		}
		return cliClampASCII(fmt.Sprintf("[%s] 100.0%% %s", j.Status, j.Message), maxCols)
	}

	doneStr := FormatBytes(j.DoneBytes)
	rateStr := fmt.Sprintf("%.2f MiB/s", j.SpeedBPS/1048576.0)
	if j.TotalBytes <= 0 {
		if line, ok := cliFitBarLine("RESTORE", "", fmt.Sprintf("%s  %s", doneStr, rateStr), 0, false, tick, 10, 28, maxCols); ok {
			return cliClampASCII(line, maxCols)
		}
		return cliClampASCII(fmt.Sprintf("RESTORE %s %s", doneStr, rateStr), maxCols)
	}

	totStr := FormatBytes(j.TotalBytes)
	pct := float64(j.DoneBytes) * 100.0 / float64(j.TotalBytes)
	var tailStr string
	if j.DoneBytes >= j.TotalBytes {
		pct = 99.9
		tailStr = "staging"
	} else {
		if pct > 99.9 {
			pct = 99.9
		}
		if j.SpeedBPS > 1024 {
			tailStr = "ETA " + cliFormatETA(float64(j.TotalBytes-j.DoneBytes)/j.SpeedBPS)
		} else {
			tailStr = "ETA --:--"
		}
	}
	pctPart := fmt.Sprintf("%5.1f%%", pct)

	candidates := [][2]string{
		{"RESTORE", fmt.Sprintf("%s/%s  %s  %s", doneStr, totStr, rateStr, tailStr)},
		{"RESTORE", fmt.Sprintf("%s  %s  %s", doneStr, rateStr, tailStr)},
		{"", fmt.Sprintf("%s  %s", doneStr, rateStr)},
	}
	for _, c := range candidates {
		if line, ok := cliFitBarLine(c[0], pctPart, c[1], pct, true, tick, 10, 32, maxCols); ok {
			return cliClampASCII(line, maxCols)
		}
	}
	return cliClampASCII(fmt.Sprintf("RESTORE %s %s", pctPart, doneStr), maxCols)
}

func cliWriteStatusLine(f *os.File, line string) {
	_, _ = f.WriteString("\r" + line + "\033[K")
}

func cliClearStatusLine(f *os.File) {
	_, _ = f.WriteString("\r\033[K")
}

func printUsage(w io.Writer, prog string) {
	fmt.Fprintf(w, "usage: %s [-u | -J | -P | -S | -V] [-f config] [-g 1|2] [-b bucket] [-c client] [-k key] [-O openssl]\n", prog)
	fmt.Fprintf(w, "       %*s [-m mount [-d 0..9 | -r archive [-t Standard|Bulk] [-o dest]]]\n", len(prog), "")
	fmt.Fprintf(w, "       %*s [-q ALL|STANDARD|DEEP_ARCHIVE|LOCAL|SSH|FTPS|FTP|MULTIPART] [-D archive_or_object]\n\n", len(prog), "")
	fmt.Fprintf(w, "modes:\n")
	fmt.Fprintf(w, "  (no action)    launch interactive console UI when attached to a TTY\n")
	fmt.Fprintf(w, "  -u, --ui       launch interactive console UI\n")
	fmt.Fprintf(w, "  -d level       dump filesystem at -m (level 0..9) simultaneously to configured targets (max %d)\n", MaxTargets)
	fmt.Fprintf(w, "                 (OpenBSD: ffs | FreeBSD: ufs,zfs | NetBSD: ffs,zfs | DragonFly: hammer2,ufs | illumos: zfs | Linux: ext2-4,xfs,btrfs,zfs)\n")
	fmt.Fprintf(w, "  -r archive     restore archive into -m (prefers fastest READY target unless -g 1|2 is set)\n")
	fmt.Fprintf(w, "  -J             poll and execute pending/thawing restore jobs (+ daily orphan sweep)\n")
	fmt.Fprintf(w, "  -P             abort/remove stale incomplete uploads & temp files (>1h old; -c ALL for all clients)\n")
	fmt.Fprintf(w, "  -q class       query objects (or MULTIPART incomplete uploads) across configured target(s)\n")
	fmt.Fprintf(w, "  -D target      delete snapshot base name (all 4 objects) or single object from target(s)\n")
	fmt.Fprintf(w, "  -S             verify SSL ChaCha20+PBKDF2+HMAC-SHA256, host dump tools, & target access\n")
	fmt.Fprintf(w, "  -V, --version  print kerr version and target platform, then exit\n\n")
	fmt.Fprintf(w, "options:\n")
	fmt.Fprintf(w, "  -f path        configuration file (default %s)\n", DefaultConfigFile)
	fmt.Fprintf(w, "  -g 1|2         select target slot 1 or 2 for -u, -r, -q, -D, -P, or -S (default: auto / all)\n")
	fmt.Fprintf(w, "  -b bucket      override/set S3 target bucket name\n")
	fmt.Fprintf(w, "  -c client      client identifier (default short hostname; ALL with -q MULTIPART or -P)\n")
	fmt.Fprintf(w, "  -k path        0400 master keyfile path\n")
	fmt.Fprintf(w, "  -O path        override openssl/libressl binary path\n")
	fmt.Fprintf(w, "  -m mount       mounted filesystem path (e.g. /, /var, /home)\n")
	fmt.Fprintf(w, "  -t tier        Glacier retrieval tier: Standard (3-5h) | Bulk (5-12h)\n")
	fmt.Fprintf(w, "  -o dest        restore to alternate filename/directory instead of overwriting\n")
}

func parseCLI(prog string, args []string) (CLIOptions, bool, bool, bool, error) {
	opts := CLIOptions{
		ConfigPath: DefaultConfigFile,
		DumpLevel:  -1,
	}
	var showHelp bool
	var showVersion bool
	var selfTest bool

	fs := flag.NewFlagSet(prog, flag.ContinueOnError)
	fs.SetOutput(io.Discard)

	fs.BoolVar(&showHelp, "h", false, "help")
	fs.BoolVar(&showHelp, "help", false, "help")
	fs.BoolVar(&showVersion, "V", false, "version")
	fs.BoolVar(&showVersion, "version", false, "version")
	fs.BoolVar(&opts.ForceTUI, "u", false, "interactive UI")
	fs.BoolVar(&opts.ForceTUI, "ui", false, "interactive UI")
	fs.BoolVar(&opts.RunJobs, "J", false, "poll pending jobs")
	fs.BoolVar(&opts.PruneOrphans, "P", false, "prune incomplete uploads")
	fs.BoolVar(&selfTest, "S", false, "self-test")

	fs.StringVar(&opts.ConfigPath, "f", DefaultConfigFile, "config path")
	fs.IntVar(&opts.TargetSlot, "g", 0, "target slot (1 or 2)")
	fs.StringVar(&opts.Bucket, "b", "", "S3 bucket")
	fs.StringVar(&opts.Client, "c", "", "client name")
	fs.StringVar(&opts.KeyPath, "k", "", "keyfile path")
	fs.StringVar(&opts.OpenSSLBin, "O", "", "openssl binary path")
	fs.StringVar(&opts.OpenSSLBin, "openssl", "", "openssl binary path")
	fs.StringVar(&opts.Tier, "t", "", "Glacier tier")
	fs.StringVar(&opts.Mount, "m", "", "mountpoint")
	fs.IntVar(&opts.DumpLevel, "d", -1, "dump level")
	fs.StringVar(&opts.RestoreObj, "r", "", "restore archive")
	fs.StringVar(&opts.RestoreDst, "o", "", "alternate restore path")
	fs.StringVar(&opts.DeleteObj, "D", "", "delete object or snapshot")
	fs.StringVar(&opts.QueryMode, "q", "", "query storage class")

	if err := fs.Parse(args); err != nil {
		return opts, false, false, false, err
	}
	if showHelp {
		return opts, true, false, false, nil
	}
	if showVersion {
		return opts, false, true, false, nil
	}
	if fs.NArg() > 0 {
		return opts, false, false, false, fmt.Errorf("unexpected positional argument %q", fs.Arg(0))
	}
	if opts.TargetSlot < 0 || opts.TargetSlot > MaxTargets {
		return opts, false, false, false, fmt.Errorf("invalid -g target slot %d (expected 1..%d)", opts.TargetSlot, MaxTargets)
	}
	if opts.Tier != "" {
		up := strings.ToLower(strings.TrimSpace(opts.Tier))
		if up != "standard" && up != "bulk" {
			return opts, false, false, false, fmt.Errorf("invalid Glacier tier %q (expected Standard or Bulk)", opts.Tier)
		}
	}
	return opts, false, false, selfTest, nil
}

func runQuery(ctx context.Context, eng *Engine, targetSlot int, mode string) error {
	q := strings.ToUpper(strings.TrimSpace(mode))
	switch q {
	case "ALL", "STANDARD", "DEEP_ARCHIVE", "LOCAL", "SSH", "FTPS", "FTP", "MULTIPART":
	default:
		return fmt.Errorf("invalid -q mode %q (expected ALL, STANDARD, DEEP_ARCHIVE, LOCAL, SSH, FTPS, FTP, or MULTIPART)", mode)
	}

	cfg := eng.ConfigSnapshot()
	stores, err := eng.SelectStores(ctx, targetSlot)
	if err != nil {
		return err
	}
	client := cfg.EffectiveClient()

	if q == "MULTIPART" {
		scopeClient := client
		if strings.EqualFold(scopeClient, "ALL") {
			scopeClient = ""
		}
		for idx, store := range stores {
			inc, lErr := store.ListIncompleteUploads(ctx, scopeClient)
			if lErr != nil {
				return fmt.Errorf("target %d (%s): %w", store.Slot(), store.DisplayURI(scopeClient), lErr)
			}
			if len(stores) > 1 {
				if idx > 0 {
					fmt.Println()
				}
				fmt.Printf("=== Target %d (%s): %s ===\n", store.Slot(), strings.ToUpper(store.Driver()), store.DisplayURI(scopeClient))
			}
			if len(inc) == 0 {
				continue
			}
			fmt.Printf("%-13s  %5s  %12s  %-19s  %-48s  %s\n",
				"STORAGE_CLASS", "PARTS", "SIZE", "INITIATED", "KEY", "UPLOAD_ID")
			for _, u := range inc {
				ts := "—"
				if !u.Initiated.IsZero() {
					ts = u.Initiated.Format("2006-01-02 15:04:05")
				}
				fmt.Printf("%-13s  %5d  %12s  %-19s  %-48s  %s\n",
					u.StorageClass,
					u.Parts,
					FormatBytes(u.Size),
					ts,
					u.Key,
					u.UploadID,
				)
			}
		}
		return nil
	}

	for idx, store := range stores {
		objs, err := store.ListObjects(ctx, client, q)
		if err != nil {
			return fmt.Errorf("target %d (%s): %w", store.Slot(), store.DisplayURI(client), err)
		}

		// Probe HeadStatus on S3 archive-class dumps with bounded concurrency to report live thaw states.
		jobs := make(chan int, len(objs))
		for i := range objs {
			if isArchiveStorageClass(objs[i].StorageClass) && strings.HasSuffix(objs[i].Key, ".zst.dat") {
				jobs <- i
			}
		}
		close(jobs)

		var wg sync.WaitGroup
		for w := 0; w < 6; w++ {
			wg.Add(1)
			go func(st TargetStore) {
				defer wg.Done()
				for oIdx := range jobs {
					if hs, hErr := st.HeadStatus(ctx, objs[oIdx].Key); hErr == nil {
						objs[oIdx].GlacierState = hs.GlacierState
						objs[oIdx].RestoreExpiry = hs.RestoreExpiry
					}
				}
			}(store)
		}
		wg.Wait()

		if len(stores) > 1 {
			if idx > 0 {
				fmt.Println()
			}
			fmt.Printf("=== Target %d (%s): %s ===\n", store.Slot(), strings.ToUpper(store.Driver()), store.DisplayURI(client))
		}
		if len(objs) == 0 {
			continue
		}

		fmt.Printf("%-13s  %-8s  %12s  %-19s  %s\n", "STORAGE_CLASS", "STATE", "SIZE", "LAST_MODIFIED", "KEY")
		for _, o := range objs {
			ts := "—"
			if !o.LastModified.IsZero() {
				ts = o.LastModified.Format("2006-01-02 15:04:05")
			}
			fmt.Printf("%-13s  %-8s  %12s  %-19s  %s\n",
				o.StorageClass,
				o.GlacierState,
				FormatBytes(o.Size),
				ts,
				o.Key,
			)
		}
	}
	return nil
}

func runPrune(ctx context.Context, eng *Engine, targetSlot int) error {
	cfg := eng.ConfigSnapshot()
	scopeClient := cfg.EffectiveClient()
	if strings.EqualFold(scopeClient, "ALL") {
		scopeClient = ""
	}
	results, err := eng.PruneTargetOrphans(ctx, targetSlot, scopeClient, DefaultManualPruneMinAge)
	for _, res := range results {
		if len(res.Reaped) == 0 {
			fmt.Printf("target %d (%s): clean — 0 stale incomplete uploads (>%s)\n",
				res.Slot, res.DisplayURI, DefaultManualPruneMinAge)
			continue
		}
		for _, u := range res.Reaped {
			ts := "—"
			if !u.Initiated.IsZero() {
				ts = u.Initiated.Format("2006-01-02 15:04:05")
			}
			fmt.Printf("pruned on target %d (%s): %s [class=%s parts=%d size=%s initiated=%s id=%s]\n",
				res.Slot, res.DisplayURI, u.Key, u.StorageClass, u.Parts, FormatBytes(u.Size), ts, u.UploadID)
		}
	}
	return err
}

func runDelete(ctx context.Context, eng *Engine, targetSlot int, target string) error {
	cfg := eng.ConfigSnapshot()
	stores, err := eng.SelectStores(ctx, targetSlot)
	if err != nil {
		return err
	}
	client := cfg.EffectiveClient()
	arg := strings.TrimSpace(target)

	hasExplicitExt := strings.HasSuffix(arg, ".zst.dat") ||
		strings.HasSuffix(arg, ".hmac") ||
		strings.HasSuffix(arg, ".zst")

	if !hasExplicitExt {
		mounts, _ := ListMounts()
		if meta, ok := ParseArchiveBase(client, arg, mounts); ok {
			for _, store := range stores {
				if err := store.DeleteSnapshot(ctx, meta); err != nil {
					return fmt.Errorf("target %d (%s): %w", store.Slot(), store.DisplayURI(client), err)
				}
				fmt.Printf("deleted snapshot bundle on target %d (%s): %s\n",
					store.Slot(), store.DisplayURI(client), meta.BaseName)
			}
			return nil
		}
	}

	key := ResolveClientKey(client, arg)
	for _, store := range stores {
		if err := store.DeleteObject(ctx, key); err != nil {
			return fmt.Errorf("target %d (%s): %w", store.Slot(), store.DisplayURI(client), err)
		}
		fmt.Printf("deleted object on target %d (%s): %s\n", store.Slot(), store.DisplayURI(client), key)
	}
	return nil
}

func runSelfTest(ctx context.Context, eng *Engine, targetSlot int) error {
	cfg := eng.ConfigSnapshot()
	if err := EnsureDirs(cfg); err != nil {
		return err
	}
	client := cfg.EffectiveClient()
	km, err := eng.EnsureKeyForClient(client, true)
	if err != nil {
		return err
	}
	defer km.Wipe()

	rt, err := SelfTestSSL(ctx, cfg, km)
	if err != nil {
		return err
	}
	keyAction := "verified"
	if km.Created {
		keyAction = "generated (0400)"
	}

	fmt.Printf("%-11s: %s (%s)\n", "version", Version(), PlatformArch())
	fmt.Printf("%-11s: %s (dumpdates=%s)\n", "platform", PlatformName, cfg.EffectiveDumpDatesPath())
	fmt.Printf("%-11s: PASS — %s (%s, %s + PBKDF2-100k + HMAC-SHA256)\n", "crypto", rt.Version, rt.Binary, rt.CipherFlag)
	fmt.Printf("%-11s: %s [%s, id=%s]\n", "keyfile", km.Path, keyAction, km.Fingerprint())
	for _, line := range ProbeHostTools() {
		fmt.Println(line)
	}

	configured, err := cfg.ConfiguredTargets()
	if err != nil {
		return err
	}
	if len(configured) == 0 {
		fmt.Printf("%-11s: SKIPPED — no backup targets configured yet (use -b, config.json, or TUI View 4)\n", "targets")
		return nil
	}

	stores, err := eng.SelectStores(ctx, targetSlot)
	if err != nil {
		return err
	}
	for _, store := range stores {
		label := fmt.Sprintf("target %d", store.Slot())
		if err := store.TestConnection(ctx, client); err != nil {
			return fmt.Errorf("%s (%s): %w", label, store.DisplayURI(client), err)
		}
		fmt.Printf("%-11s: PASS — %s (%s reachable)\n", label, store.DisplayURI(client), strings.ToUpper(store.Driver()))

		if s3st, ok := store.(*S3Store); ok {
			totalMP, staleMP, oldestMP, mpErr := s3st.BucketIncompleteSummary(ctx, DefaultAutoPruneMinAge)
			switch {
			case mpErr != nil:
				fmt.Printf("%-11s: WARN — multipart check skipped (%v)\n", "multipart", mpErr)
			case staleMP > 0:
				fmt.Printf("%-11s: WARN — %d stale incomplete multipart upload(s) in s3://%s/ (oldest %s; run 'kerr -c ALL -q MULTIPART')\n",
					"multipart", staleMP, s3st.BucketName(), oldestMP.Format("2006-01-02 15:04:05"))
			case totalMP > 0:
				fmt.Printf("%-11s: INFO — %d active/recent multipart upload(s) (<%s old) in s3://%s/\n",
					"multipart", totalMP, DefaultAutoPruneMinAge, s3st.BucketName())
			default:
				fmt.Printf("%-11s: PASS — 0 incomplete multipart uploads in s3://%s/\n", "multipart", s3st.BucketName())
			}
		}
	}
	return nil
}

func main() {
	prog := filepath.Base(os.Args[0])
	opts, showHelp, showVersion, selfTest, err := parseCLI(prog, os.Args[1:])
	if err != nil {
		fmt.Fprintf(os.Stderr, "%s: %v\n\n", prog, err)
		printUsage(os.Stderr, prog)
		os.Exit(1)
	}
	if showHelp {
		printUsage(os.Stdout, prog)
		return
	}
	if showVersion {
		fmt.Println(VersionBanner())
		return
	}

	actionCount := 0
	if opts.ForceTUI {
		actionCount++
	}
	if opts.DumpLevel != -1 {
		actionCount++
	}
	if opts.RestoreObj != "" {
		actionCount++
	}
	if opts.DeleteObj != "" {
		actionCount++
	}
	if opts.QueryMode != "" {
		actionCount++
	}
	if opts.RunJobs {
		actionCount++
	}
	if opts.PruneOrphans {
		actionCount++
	}
	if selfTest {
		actionCount++
	}
	if actionCount > 1 {
		fmt.Fprintf(os.Stderr, "%s: conflicting action flags specified\n\n", prog)
		printUsage(os.Stderr, prog)
		os.Exit(1)
	}

	cfg, err := LoadConfig(opts.ConfigPath)
	if err != nil {
		fmt.Fprintf(os.Stderr, "%s: %v\n", prog, err)
		os.Exit(1)
	}
	cfg.ApplyCLI(opts)

	eng := NewEngine(cfg, opts.ConfigPath)

	ctx, stopSignals := signal.NotifyContext(context.Background(), unix.SIGINT, unix.SIGTERM)
	defer stopSignals()

	ttyOut := isTerminal(os.Stderr)

	// Default to TUI when invoked interactively with no CLI action flags (or explicitly via -u/--ui).
	if opts.ForceTUI || actionCount == 0 {
		if !opts.ForceTUI && !isTerminal(os.Stdin) {
			printUsage(os.Stderr, prog)
			os.Exit(1)
		}
		if err := RunTUI(ctx, eng, opts.TargetSlot); err != nil {
			fmt.Fprintf(os.Stderr, "%s: UI error: %v\n", prog, err)
			os.Exit(1)
		}
		return
	}

	switch {
	case selfTest:
		if err := runSelfTest(ctx, eng, opts.TargetSlot); err != nil {
			fmt.Fprintf(os.Stderr, "%s: self-test failed: %v\n", prog, err)
			os.Exit(1)
		}

	case opts.DumpLevel != -1:
		if opts.TargetSlot != 0 {
			fmt.Fprintf(os.Stderr, "%s: cannot combine -g with -d (dumps always stream to all configured targets to keep incremental chains synchronized)\n", prog)
			os.Exit(1)
		}
		if strings.TrimSpace(opts.Mount) == "" {
			fmt.Fprintf(os.Stderr, "%s: -m missing argument\n\n", prog)
			printUsage(os.Stderr, prog)
			os.Exit(1)
		}
		var (
			onProg func(DumpProgress)
			progMu sync.Mutex
			tick   int
		)
		if ttyOut {
			onProg = func(p DumpProgress) {
				progMu.Lock()
				line := cliFormatDumpProgress(p, tick, cliTermCols(os.Stderr))
				tick++
				cliWriteStatusLine(os.Stderr, line)
				progMu.Unlock()
			}
		}
		meta, changed, err := eng.RunDump(ctx, opts.Mount, opts.DumpLevel, onProg)
		if ttyOut {
			cliClearStatusLine(os.Stderr)
		}
		if err != nil {
			if errors.Is(err, context.Canceled) {
				fmt.Fprintf(os.Stderr, "%s: dump interrupted\n", prog)
			} else {
				fmt.Fprintf(os.Stderr, "%s: %v\n", prog, err)
			}
			os.Exit(1)
		}
		if !changed {
			fmt.Printf("%s: no change for %s (dump level %d)\n", prog, opts.Mount, opts.DumpLevel)
			return
		}
		if ttyOut && meta != nil {
			tCfgs, _ := eng.ConfigSnapshot().ActiveTargets()
			var uris []string
			for _, tc := range tCfgs {
				uris = append(uris, tc.DisplayURI(meta.Client)+meta.DataFile)
			}
			fmt.Printf("%s: uploaded %s (+ HMAC & catalog) -> %s\n", prog, meta.BaseName, strings.Join(uris, " & "))
		}

	case opts.RestoreObj != "":
		if strings.TrimSpace(opts.Mount) == "" {
			fmt.Fprintf(os.Stderr, "%s: -m missing argument\n\n", prog)
			printUsage(os.Stderr, prog)
			os.Exit(1)
		}
		var (
			progMu    sync.Mutex
			tick      int
			lastState string
		)
		onProg := func(j RestoreJob) {
			progMu.Lock()
			defer progMu.Unlock()
			if j.Status == JobThawing {
				if lastState != JobThawing || !ttyOut {
					if ttyOut {
						cliClearStatusLine(os.Stderr)
					}
					fmt.Fprintf(os.Stderr, "%s: [%s] %s — polling every 15m...\n",
						time.Now().Format(time.RFC3339), j.Archive.BaseName, j.Message)
				}
				lastState = j.Status
				return
			}
			lastState = j.Status
			if ttyOut {
				line := cliFormatRestoreProgress(j, tick, cliTermCols(os.Stderr))
				tick++
				cliWriteStatusLine(os.Stderr, line)
			}
		}
		err := eng.RunCLIRestore(ctx, opts.TargetSlot, opts.RestoreObj, opts.Mount, opts.Tier, opts.RestoreDst, onProg)
		if ttyOut {
			cliClearStatusLine(os.Stderr)
		}
		if err != nil {
			fmt.Fprintf(os.Stderr, "%s: restore failed: %v\n", prog, err)
			os.Exit(1)
		}
		if ttyOut {
			fmt.Printf("%s: restore verified and committed to %s\n", prog, opts.Mount)
		}

	case opts.RunJobs:
		if err := eng.PollAndRunPendingJobs(ctx); err != nil {
			fmt.Fprintf(os.Stderr, "%s: job poll error: %v\n", prog, err)
			os.Exit(1)
		}

	case opts.PruneOrphans:
		if err := runPrune(ctx, eng, opts.TargetSlot); err != nil {
			fmt.Fprintf(os.Stderr, "%s: prune error: %v\n", prog, err)
			os.Exit(1)
		}

	case opts.QueryMode != "":
		if err := runQuery(ctx, eng, opts.TargetSlot, opts.QueryMode); err != nil {
			fmt.Fprintf(os.Stderr, "%s: %v\n", prog, err)
			os.Exit(1)
		}

	case opts.DeleteObj != "":
		if err := runDelete(ctx, eng, opts.TargetSlot, opts.DeleteObj); err != nil {
			fmt.Fprintf(os.Stderr, "%s: %v\n", prog, err)
			os.Exit(1)
		}
	}
}
