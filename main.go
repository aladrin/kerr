//go:build openbsd || linux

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
	"strings"
	"sync"
	"time"

	"golang.org/x/sys/unix"
)

func isTerminal(f *os.File) bool {
	if f == nil {
		return false
	}
	_, err := getTermios(int(f.Fd()))
	return err == nil
}

func printUsage(w io.Writer, prog string) {
	fmt.Fprintf(w, "usage: %s [-u | -J | -S | -V] [-f config] [-g 1|2] [-b bucket] [-c client] [-k key] [-O openssl]\n", prog)
	fmt.Fprintf(w, "       %*s [-m mount [-d 0..9 | -r archive [-t Standard|Bulk] [-o dest]]]\n", len(prog), "")
	fmt.Fprintf(w, "       %*s [-q ALL|STANDARD|DEEP_ARCHIVE|LOCAL|SSH|FTPS|FTP] [-D archive_or_object]\n\n", len(prog), "")
	fmt.Fprintf(w, "modes:\n")
	fmt.Fprintf(w, "  (no action)    launch interactive console UI when attached to a TTY\n")
	fmt.Fprintf(w, "  -u, --ui       launch interactive console UI\n")
	fmt.Fprintf(w, "  -d level       dump filesystem at -m (level 0..9) simultaneously to configured targets (max %d)\n", MaxTargets)
	fmt.Fprintf(w, "                 (OpenBSD: ffs | Linux: ext2/3/4, xfs, btrfs, zfs -> s3, local/nfs/cifs, ssh, ftps/ftp)\n")
	fmt.Fprintf(w, "  -r archive     restore archive into -m (prefers fastest READY target unless -g 1|2 is set)\n")
	fmt.Fprintf(w, "  -J             poll and execute pending/thawing restore jobs (cron-friendly)\n")
	fmt.Fprintf(w, "  -q class       query objects for client across configured target(s)\n")
	fmt.Fprintf(w, "  -D target      delete snapshot base name (all 4 objects) or single object from target(s)\n")
	fmt.Fprintf(w, "  -S             verify SSL ChaCha20+PBKDF2+HMAC-SHA256, host dump tools, & target access\n")
	fmt.Fprintf(w, "  -V, --version  print kerr version and target platform, then exit\n\n")
	fmt.Fprintf(w, "options:\n")
	fmt.Fprintf(w, "  -f path        configuration file (default %s)\n", DefaultConfigFile)
	fmt.Fprintf(w, "  -g 1|2         select target slot 1 or 2 for -u, -r, -q, -D, or -S (default: auto / all)\n")
	fmt.Fprintf(w, "  -b bucket      override/set S3 target bucket name\n")
	fmt.Fprintf(w, "  -c client      client identifier (default short hostname)\n")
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
	case "ALL", "STANDARD", "DEEP_ARCHIVE", "LOCAL", "SSH", "FTPS", "FTP":
	default:
		return fmt.Errorf("invalid -q mode %q (expected ALL, STANDARD, DEEP_ARCHIVE, LOCAL, SSH, FTPS, or FTP)", mode)
	}

	cfg := eng.ConfigSnapshot()
	stores, err := eng.SelectStores(ctx, targetSlot)
	if err != nil {
		return err
	}
	client := cfg.EffectiveClient()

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
		var onProg func(DumpProgress)
		if ttyOut {
			onProg = func(p DumpProgress) {
				fmt.Fprintf(os.Stderr, "\r\033[K[%s] raw=%s cipher=%s rate=%.2f MiB/s catalog=%d",
					p.Phase,
					FormatBytes(p.RawBytes),
					FormatBytes(p.CipherBytes),
					p.SpeedBPS/1048576.0,
					p.CatalogCount,
				)
			}
		}
		meta, changed, err := eng.RunDump(ctx, opts.Mount, opts.DumpLevel, onProg)
		if ttyOut {
			fmt.Fprint(os.Stderr, "\r\033[K")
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
		lastState := ""
		onProg := func(j RestoreJob) {
			if j.Status == JobThawing {
				if lastState != JobThawing || !ttyOut {
					fmt.Fprintf(os.Stderr, "%s: [%s] %s — polling every 15m...\n",
						time.Now().Format(time.RFC3339), j.Archive.BaseName, j.Message)
				}
				lastState = j.Status
				return
			}
			lastState = j.Status
			if ttyOut {
				pct := 0.0
				if j.TotalBytes > 0 {
					pct = float64(j.DoneBytes) * 100.0 / float64(j.TotalBytes)
				}
				fmt.Fprintf(os.Stderr, "\r\033[K[%s] %5.1f%% (%s / %s) %.2f MiB/s — %s",
					j.Status, pct, FormatBytes(j.DoneBytes), FormatBytes(j.TotalBytes),
					j.SpeedBPS/1048576.0, j.Message)
			}
		}
		err := eng.RunCLIRestore(ctx, opts.TargetSlot, opts.RestoreObj, opts.Mount, opts.Tier, opts.RestoreDst, onProg)
		if ttyOut {
			fmt.Fprint(os.Stderr, "\r\033[K")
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
