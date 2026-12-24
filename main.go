//go:build openbsd || linux || freebsd || netbsd || dragonfly || illumos || plan9

package main

import (
	"bufio"
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"path/filepath"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

var cliSpinnerFrames = [4]byte{'|', '/', '-', '\\'}

type multiStringFlag []string

func (m *multiStringFlag) String() string {
	return strings.Join(*m, ",")
}

func (m *multiStringFlag) Set(val string) error {
	*m = append(*m, val)
	return nil
}

func cliTermCols(f *os.File) int {
	if c := queryFDCols(f); c > 0 {
		return c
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
	driver = strings.TrimPrefix(driver, "plan9-")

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
		if p := j.SpeedBPS; p > 1024 {
			tailStr = "ETA " + cliFormatETA(float64(j.TotalBytes-j.DoneBytes)/p)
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

func readCLIPassphrase(prompt string) (string, error) {
	if runtime.GOOS != "plan9" || isTerminal(os.Stdin) {
		sess, err := openPromptTTYSession()
		if err == nil {
			out := sess.Out
			if out == nil {
				out = sess.File
			}
			_, _ = out.WriteString(prompt)
			var buf []byte
			var one [1]byte
			for {
				n, rErr := sess.File.Read(one[:])
				if n > 0 {
					ch := one[0]
					switch ch {
					case 0x03:
						_, _ = out.WriteString("\r\n")
						sess.Restore()
						clear(buf)
						return "", errors.New("interrupted")
					case 0x04:
						if len(buf) == 0 {
							_, _ = out.WriteString("\r\n")
							sess.Restore()
							return "", io.EOF
						}
					case '\r', '\n':
						_, _ = out.WriteString("\r\n")
						sess.Restore()
						res := string(buf)
						clear(buf)
						return res, nil
					case 127, '\b':
						if len(buf) > 0 {
							buf[len(buf)-1] = 0
							buf = buf[:len(buf)-1]
						}
					case 0x15:
						clear(buf)
						buf = buf[:0]
					default:
						if ch >= 0x20 {
							buf = append(buf, ch)
						}
					}
				}
				if rErr != nil {
					_, _ = out.WriteString("\r\n")
					sess.Restore()
					res := string(buf)
					clear(buf)
					if len(res) > 0 && errors.Is(rErr, io.EOF) {
						return res, nil
					}
					return "", rErr
				}
			}
		}
		if isTerminal(os.Stdin) {
			return "", fmt.Errorf("disable terminal echo for passphrase prompt: %w", err)
		}
	}
	fmt.Fprint(os.Stderr, prompt)
	br := bufio.NewReader(os.Stdin)
	line, err := br.ReadString('\n')
	if err != nil && len(line) == 0 {
		return "", err
	}
	return strings.TrimRight(line, "\r\n"), nil
}

func printUsage(w io.Writer, prog string) {
	fmt.Fprintf(w, "usage: %s [-u | -J | -P | -S | -V] [-f config] [-g 1|2] [-b bucket] [-c client] [-k key] [-O openssl]\n", prog)
	fmt.Fprintf(w, "       %*s [-m mount [-d 0..9 | [-H origin] [-R dest_peer] -r archive [-X] [-p relpath]... [-t Standard|Bulk] [-o dest]]]\n", len(prog), "")
	fmt.Fprintf(w, "       %*s [-q ALL|STANDARD|DEEP_ARCHIVE|LOCAL|SSH|FTPS|FTP|MULTIPART] [-D archive_or_object]\n", len(prog), "")
	fmt.Fprintf(w, "       %*s [--peer-list | --peer-add [user@]host[:port] | --peer-sync | --peer-passwd | --peer-remove client]\n\n", len(prog), "")
	fmt.Fprintf(w, "modes:\n")
	fmt.Fprintf(w, "  (no action)        launch interactive 4-view console UI when attached to an ANSI TTY\n")
	fmt.Fprintf(w, "  -u, --ui           launch interactive console UI\n")
	fmt.Fprintf(w, "  -d level           dump filesystem at -m (level 0..9) simultaneously to configured targets (max %d)\n", MaxTargets)
	fmt.Fprintf(w, "                     (OpenBSD: ffs | FreeBSD: ufs,zfs | NetBSD: ffs,zfs | DragonFly: hammer2,ufs | illumos: zfs | Linux: ext2-4,xfs,btrfs,zfs,vfat,nilfs2,cephfs | Plan 9: gefs)\n")
	fmt.Fprintf(w, "  -r archive         restore archive into -m (or onto -R dest_peer; prefers highest-ranked READY target)\n")
	fmt.Fprintf(w, "  -J                 poll pending/thawing restore jobs (+ orphan sweep & peer escrow sync)\n")
	fmt.Fprintf(w, "  -P                 abort/remove stale incomplete uploads & temp files (>1h old; -c ALL for all clients)\n")
	fmt.Fprintf(w, "  -q class           query objects (or MULTIPART incomplete uploads) across configured target(s)\n")
	fmt.Fprintf(w, "  -D target          delete snapshot base name (all 4 objects) or single object from target(s)\n")
	fmt.Fprintf(w, "  -S                 verify ChaCha20+PBKDF2+HMAC-SHA256, PQ-hybrid P2P crypto, host tools, & target access\n")
	fmt.Fprintf(w, "  --peer-list        list distributed SSH peer registry, P2P PQ posture, capabilities, & escrow status\n")
	fmt.Fprintf(w, "  --peer-add spec    enroll peer over SSH ([user@]host[:port], default user _kerr)\n")
	fmt.Fprintf(w, "  --peer-sync        synchronize peer registry & encrypted .escrow bundles across pool\n")
	fmt.Fprintf(w, "  --peer-passwd      set or rotate the Pool Escrow Passphrase across sealed .escrow bundles\n")
	fmt.Fprintf(w, "  --peer-remove id   remove peer from local registry\n")
	fmt.Fprintf(w, "  --cancel-job id    terminate active restore worker, clean staging, & wipe job lease\n")
	fmt.Fprintf(w, "  -V, --version      print kerr version and target platform, then exit\n\n")
	fmt.Fprintf(w, "options:\n")
	fmt.Fprintf(w, "  -f path            configuration file (default %s)\n", DefaultConfigFile)
	fmt.Fprintf(w, "  -g 1|2             select target slot 1 or 2 for -u, -r, -q, -D, -P, or -S (default: auto / all)\n")
	fmt.Fprintf(w, "  -b bucket          override/set S3 target bucket name\n")
	fmt.Fprintf(w, "  -c client          client identifier (default short hostname; ALL with -q MULTIPART or -P)\n")
	fmt.Fprintf(w, "  -H, --origin id    snapshot origin peer client for cross-peer restore (-r)\n")
	fmt.Fprintf(w, "  -R, --dest-peer id restore destination peer client for remote restore (-r)\n")
	fmt.Fprintf(w, "  --peer-key path    SSH identity (-i) or Plan 9 thumbfile (-t) for peer RPC\n")
	fmt.Fprintf(w, "  -k path            0400 master keyfile path\n")
	fmt.Fprintf(w, "  -O path            override openssl/libressl binary path\n")
	fmt.Fprintf(w, "  -m mount           mounted filesystem path (e.g. /, /var, /home, /n/gefsdata)\n")
	fmt.Fprintf(w, "  -p, --path rel     selective restore path relative to -m (repeatable; default: full archive)\n")
	fmt.Fprintf(w, "  -X, --chain        restore full L0..Ln incremental chain ending at -r archive in order\n")
	fmt.Fprintf(w, "  -t tier            Glacier retrieval tier: Standard (3-5h) | Bulk (5-12h)\n")
	fmt.Fprintf(w, "  -o dest            restore to alternate filename/directory instead of overwriting\n")
}

func parseCLI(prog string, args []string) (CLIOptions, bool, bool, bool, error) {
	opts := CLIOptions{
		ConfigPath: DefaultConfigFile,
		DumpLevel:  -1,
	}
	var showHelp bool
	var showVersion bool
	var selfTest bool
	var restorePaths multiStringFlag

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

	fs.BoolVar(&opts.PeerStdio, "peer-stdio", false, "SSH stdio JSON-RPC server")
	fs.BoolVar(&opts.PeerPriv, "peer-priv", false, "privileged helper gate")
	fs.StringVar(&opts.PeerCaller, "peer-caller", "", "peer caller ID")
	fs.StringVar(&opts.RunJobID, "run-job", "", "detached restore worker ID")
	fs.StringVar(&opts.CancelJobID, "cancel-job", "", "cancel restore job ID")
	fs.BoolVar(&opts.PeerList, "peer-list", false, "list peer pool")
	fs.StringVar(&opts.PeerAdd, "peer-add", "", "enroll peer")
	fs.StringVar(&opts.PeerRemove, "peer-remove", "", "remove peer")
	fs.BoolVar(&opts.PeerSync, "peer-sync", false, "sync peer pool")
	fs.BoolVar(&opts.PeerPasswd, "peer-passwd", false, "rotate pool escrow passphrase")
	fs.StringVar(&opts.PeerSSHKeyFlag, "peer-key", "", "peer SSH key")

	fs.StringVar(&opts.ConfigPath, "f", DefaultConfigFile, "config path")
	fs.IntVar(&opts.TargetSlot, "g", 0, "target slot (1 or 2)")
	fs.StringVar(&opts.Bucket, "b", "", "S3 bucket")
	fs.StringVar(&opts.Client, "c", "", "client name")
	fs.StringVar(&opts.OriginPeer, "H", "", "origin peer")
	fs.StringVar(&opts.OriginPeer, "origin", "", "origin peer")
	fs.StringVar(&opts.DestPeer, "R", "", "destination peer")
	fs.StringVar(&opts.DestPeer, "dest-peer", "", "destination peer")
	fs.StringVar(&opts.KeyPath, "k", "", "keyfile path")
	fs.StringVar(&opts.OpenSSLBin, "O", "", "openssl binary path")
	fs.StringVar(&opts.OpenSSLBin, "openssl", "", "openssl binary path")
	fs.StringVar(&opts.Tier, "t", "", "Glacier tier")
	fs.StringVar(&opts.Mount, "m", "", "mountpoint")
	fs.IntVar(&opts.DumpLevel, "d", -1, "dump level")
	fs.StringVar(&opts.RestoreObj, "r", "", "restore archive")
	fs.StringVar(&opts.RestoreDst, "o", "", "alternate restore path")
	fs.Var(&restorePaths, "p", "selective restore relative path (repeatable)")
	fs.Var(&restorePaths, "path", "selective restore relative path (repeatable)")
	fs.BoolVar(&opts.RestoreChain, "X", false, "restore full L0..Ln dump chain")
	fs.BoolVar(&opts.RestoreChain, "chain", false, "restore full L0..Ln dump chain")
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
	if len(restorePaths) > 0 {
		if strings.TrimSpace(opts.RestoreObj) == "" {
			return opts, false, false, false, errors.New("-p/--path requires -r <archive>")
		}
		normPaths, err := NormalizeRestorePaths(restorePaths)
		if err != nil {
			return opts, false, false, false, err
		}
		opts.RestorePaths = normPaths
	}
	if opts.RestoreChain && strings.TrimSpace(opts.RestoreObj) == "" {
		return opts, false, false, false, errors.New("-X/--chain requires -r <archive>")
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
	unlock, err := eng.AcquireImmediateLock(ctx)
	if err != nil {
		return err
	}
	defer func() { _ = unlock() }()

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
	_ = ensurePeersStoragePerms(cfg)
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
	pqSummary, err := SelfTestPQCrypto()
	if err != nil {
		return fmt.Errorf("P2P PQ-hybrid self-test: %w", err)
	}
	p2pKS, err := EnsurePeerP2PKeySet(cfg, true)
	if err != nil {
		return fmt.Errorf("P2P keyfile: %w", err)
	}
	defer p2pKS.Wipe()
	_ = SaveSelfP2PPublicBundle(cfg, p2pKS.Public)

	_, _ = RefreshSelfPeerState(ctx, cfg, "")

	keyAction := "verified"
	if km.Created {
		keyAction = "generated (0400)"
	}
	p2pAction := "verified"
	if p2pKS.Created {
		p2pAction = "generated (0400)"
	}

	fmt.Printf("%-11s: %s (%s)\n", "version", Version(), PlatformArch())
	fmt.Printf("%-11s: %s (dumpdates=%s)\n", "platform", PlatformName, cfg.EffectiveDumpDatesPath())
	fmt.Printf("%-11s: PASS — %s (%s, %s + PBKDF2-100k + HMAC-SHA256)\n", "crypto", rt.Version, rt.Binary, rt.CipherFlag)
	fmt.Printf("%-11s: PASS — %s\n", "p2p crypto", pqSummary)
	fmt.Printf("%-11s: %s [%s, id=%s]\n", "keyfile", km.Path, keyAction, km.Fingerprint())
	fmt.Printf("%-11s: %s [%s, %s]\n", "p2p key", p2pKS.Path, p2pAction, p2pKS.Public.PostureSummary())
	fmt.Printf("%-11s: kex=%s pq_pubkey=%v\n", "ssh p2p", localSSHPreferredKexSummary(), localSSHSupportsPQHybridKey())
	fmt.Printf("%-11s: trust=%s access=%s escrow_creds=%v ec_fallback=%v\n",
		"peer policy", cfg.EffectivePeerTrustMode(), cfg.EffectivePeerAccess(), cfg.EffectiveEscrowTargetSecrets(), cfg.EffectivePeerPQAllowECFallback())
	for _, line := range ProbeHostTools() {
		fmt.Println(line)
	}

	configured, err := cfg.ConfiguredTargets()
	if err != nil {
		return err
	}
	if len(configured) == 0 {
		fmt.Printf("%-11s: SKIPPED — no backup targets configured yet (use -b, config.json, or TUI View 3)\n", "targets")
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
			nsURI := s3st.DisplayURI("")
			totalMP, staleMP, oldestMP, mpErr := s3st.BucketIncompleteSummary(ctx, DefaultAutoPruneMinAge)
			switch {
			case mpErr != nil:
				fmt.Printf("%-11s: WARN — multipart check skipped (%v)\n", "multipart", mpErr)
			case staleMP > 0:
				fmt.Printf("%-11s: WARN — %d stale incomplete multipart upload(s) in %s (oldest %s; run 'kerr -c ALL -q MULTIPART')\n",
					"multipart", staleMP, nsURI, oldestMP.Format("2006-01-02 15:04:05"))
			case totalMP > 0:
				fmt.Printf("%-11s: INFO — %d active/recent multipart upload(s) (<%s old) in %s\n",
					"multipart", totalMP, DefaultAutoPruneMinAge, nsURI)
			default:
				fmt.Printf("%-11s: PASS — 0 incomplete multipart uploads in %s\n", "multipart", nsURI)
			}
		}
	}
	return nil
}

func runPeerList(ctx context.Context, eng *Engine) error {
	cfg := eng.ConfigSnapshot()
	if hasLocalConfigAccess(cfg) {
		_, _ = RefreshSelfPeerState(ctx, cfg, "")
	}
	reg, err := LoadPeerRegistry(cfg)
	if err != nil {
		return err
	}
	selfClient := cfg.EffectiveClient()
	var list []PeerRecord
	for _, p := range reg.Peers {
		list = append(list, p.Clone())
	}
	if _, hasSelf := reg.Peers[selfClient]; !hasSelf {
		list = append(list, BuildSelfPeerRecord(cfg, reg))
	}
	sort.Slice(list, func(i, j int) bool {
		if (list[i].Client == selfClient) != (list[j].Client == selfClient) {
			return list[i].Client == selfClient
		}
		return list[i].Client < list[j].Client
	})

	epochStr := "unset"
	if reg.PassphraseID != "" {
		epochStr = fmt.Sprintf("%s (seq %d)", reg.PassphraseID, reg.PassphraseSeq)
	}
	fmt.Printf("Pool Passphrase Epoch: %s  |  Registry: %s\n\n", epochStr, cfg.PeersRegistryPath())
	fmt.Printf("%-14s  %-22s  %-15s  %-8s  %-11s  %-11s  %-12s  %s\n",
		"CLIENT", "ENDPOINT", "OS/ARCH", "TRUST", "PEER_ACCESS", "P2P_CRYPTO", "ESCROW", "EXTRACTORS")
	for _, p := range list {
		ep := p.EndpointDisplay()
		if p.Client == selfClient {
			ep = "(self)"
		}
		osArch := p.Capabilities.OS + "/" + p.Capabilities.Arch
		esc := "MISSING"
		if p.HasEscrow {
			esc = fmt.Sprintf("SEQ=%d", p.EscrowSeq)
			if p.PassphraseID != "" {
				esc += ":" + p.PassphraseID[:min(6, len(p.PassphraseID))]
			}
		}
		fmt.Printf("%-14s  %-22s  %-15s  %-8s  %-11s  %-11s  %-12s  %s\n",
			p.Client, ep, osArch, p.TrustMode, p.PeerAccess, p.CryptoPostureBadge(), esc, p.Capabilities.Summary())
	}
	return nil
}

func runPeerAdd(ctx context.Context, eng *Engine, spec, sshKey string) error {
	_, host, port, err := ParsePeerEndpointSpec(spec)
	if err != nil {
		return err
	}
	cfg := eng.ConfigSnapshot()
	if fp, knownLine, pErr := ProbeSSHHostKey(ctx, host, port); pErr == nil && knownLine != "" {
		if isTerminal(os.Stdin) {
			fmt.Fprintf(os.Stderr, "SSH host key for %s:%d -> %s\nPin host key in %s? [y/N]: ",
				host, port, fp, cfg.PeerKnownHostsPath())
			br := bufio.NewReader(os.Stdin)
			ans, _ := br.ReadString('\n')
			if strings.EqualFold(strings.TrimSpace(ans), "y") || strings.EqualFold(strings.TrimSpace(ans), "yes") {
				if err := PinSSHHostKey(cfg, knownLine); err != nil {
					return err
				}
			}
		}
	}

	var passphrase string
	if cfg.EffectivePeerTrustMode() == PeerTrustSealed {
		if _, lErr := LoadEscrowEnvelope(cfg, cfg.EffectiveClient()); lErr != nil && isTerminal(os.Stdin) {
			passphrase, err = readCLIPassphrase("Enter Pool Escrow Passphrase to seal local escrow bundle (blank to skip): ")
			if err != nil {
				return err
			}
		}
	}

	opCtx, cancel := context.WithTimeout(ctx, 35*time.Second)
	defer cancel()
	rec, pingRes, err := eng.EnrollPeer(opCtx, spec, sshKey, "", passphrase)
	if err != nil {
		return err
	}
	fmt.Printf("enrolled peer %s (%s, %s/%s, p2p=%s, access=%s, priv=%v: %s)\n",
		rec.Client, rec.EndpointDisplay(), rec.Capabilities.OS, rec.Capabilities.Arch,
		rec.CryptoPostureBadge(), rec.PeerAccess, pingRes.PrivCheckOK, pingRes.PrivNote)
	return nil
}

func runPeerPasswd(ctx context.Context, eng *Engine) error {
	cfg := eng.ConfigSnapshot()
	needCurrent := false
	if entries, err := os.ReadDir(cfg.PeersDir()); err == nil {
		for _, de := range entries {
			if !de.IsDir() && strings.HasSuffix(de.Name(), ".escrow") {
				client := strings.TrimSuffix(de.Name(), ".escrow")
				if env, lErr := LoadEscrowEnvelope(cfg, client); lErr == nil && NormalizePeerTrustMode(env.TrustMode) == PeerTrustSealed {
					if client != cfg.EffectiveClient() {
						needCurrent = true
						break
					}
				}
			}
		}
	}

	var oldPass string
	var err error
	if needCurrent {
		oldPass, err = readCLIPassphrase("Current Pool Escrow Passphrase: ")
		if err != nil {
			return err
		}
	} else if env, lErr := LoadEscrowEnvelope(cfg, cfg.EffectiveClient()); lErr == nil && NormalizePeerTrustMode(env.TrustMode) == PeerTrustSealed {
		oldPass, err = readCLIPassphrase("Current Pool Escrow Passphrase (blank to force-mint local only): ")
		if err != nil {
			return err
		}
	}

	newPass1, err := readCLIPassphrase("New Pool Escrow Passphrase (min 8 chars): ")
	if err != nil {
		return err
	}
	newPass2, err := readCLIPassphrase("Confirm New Pool Escrow Passphrase: ")
	if err != nil {
		return err
	}
	if newPass1 != newPass2 {
		return errors.New("passphrases do not match")
	}

	rotated, pushed, passID, err := eng.RotatePoolPassphrase(ctx, oldPass, newPass1)
	if err != nil {
		return err
	}
	fmt.Printf("rotated %d sealed escrow bundle(s) [epoch=%s]; pushed to %d online peer(s)\n",
		len(rotated), passID, pushed)
	return nil
}

func runRemoteCLIRestore(ctx context.Context, eng *Engine, opts CLIOptions) error {
	cfg := eng.ConfigSnapshot()
	selfClient := cfg.EffectiveClient()
	originClient := strings.TrimSpace(opts.OriginPeer)
	if originClient == "" {
		originClient = selfClient
	}
	destClient := strings.TrimSpace(opts.DestPeer)
	if destClient == "" {
		destClient = selfClient
	}

	mounts, _ := ListMounts()
	meta, ok := ParseArchiveBase(originClient, opts.RestoreObj, mounts)
	if !ok {
		return fmt.Errorf("cannot parse archive name %q", opts.RestoreObj)
	}
	originClient = meta.Client

	if originClient != selfClient && destClient != originClient && !eng.HasUnsealedPeer(originClient) {
		if _, kErr := eng.EnsureKeyForClient(originClient, false); kErr != nil {
			if !isTerminal(os.Stdin) {
				return fmt.Errorf("origin %s escrow is sealed (interactive TTY required for passphrase)", originClient)
			}
			pass, pErr := readCLIPassphrase(fmt.Sprintf("Pool Escrow Passphrase for %s: ", originClient))
			if pErr != nil {
				return pErr
			}
			if _, uErr := eng.UnsealPeerIntoSession(ctx, originClient, pass); uErr != nil {
				return uErr
			}
		}
	}

	archives := []ArchiveMeta{meta}
	if opts.RestoreChain {
		chainMetas, cErr := eng.ResolveRestoreChain(ctx, originClient, opts.TargetSlot, meta)
		if cErr != nil {
			return cErr
		}
		archives = chainMetas
	}

	mnt := strings.TrimSpace(opts.Mount)
	if mnt == "" {
		mnt = meta.MountGuess
	}
	mode := RestoreModeOverwrite
	if strings.TrimSpace(opts.RestoreDst) != "" || destClient != originClient {
		mode = RestoreModeNewPath
	}
	fullSnap := len(opts.RestorePaths) == 0

	if !opts.RestoreChain {
		job, err := eng.DispatchPoolRestore(ctx, destClient, PeerRestoreJobSpec{
			OriginClient: originClient,
			TargetSlot:   opts.TargetSlot,
			Archive:      meta,
			MountPoint:   mnt,
			Tier:         opts.Tier,
			Mode:         mode,
			TargetDest:   opts.RestoreDst,
			MarkedPaths:  opts.RestorePaths,
			FullSnapshot: fullSnap,
		})
		if err != nil {
			return err
		}
		fmt.Printf("dispatched restore job %s onto %s (origin=%s archive=%s mode=%s dest=%s)\n",
			job.ID, destClient, originClient, meta.BaseName, job.Mode, job.TargetDest)
		return nil
	}

	sawThawing := false
	for _, arch := range archives {
		spec := PeerRestoreJobSpec{
			OriginClient: originClient,
			TargetSlot:   opts.TargetSlot,
			Archive:      arch,
			MountPoint:   mnt,
			Tier:         opts.Tier,
			Mode:         mode,
			TargetDest:   opts.RestoreDst,
			MarkedPaths:  opts.RestorePaths,
			FullSnapshot: fullSnap,
		}
		if sawThawing {
			job, err := eng.DispatchPoolRestoreDeferred(ctx, destClient, spec)
			if err != nil {
				return err
			}
			fmt.Printf("queued deferred chain restore job %s onto %s (origin=%s archive=%s status=%s dest=%s)\n",
				job.ID, destClient, originClient, arch.BaseName, job.Status, job.TargetDest)
			continue
		}
		job, err := eng.DispatchPoolRestore(ctx, destClient, spec)
		if err != nil {
			return err
		}
		fmt.Printf("dispatched restore job %s onto %s (origin=%s archive=%s mode=%s dest=%s)\n",
			job.ID, destClient, originClient, arch.BaseName, job.Mode, job.TargetDest)

		finalJob, wErr := eng.WaitForPeerRestoreJob(ctx, destClient, job.ID)
		if wErr != nil {
			return wErr
		}
		if finalJob.Status == JobThawing {
			sawThawing = true
			fmt.Printf("restore job %s thawing on %s (%s); remaining chain levels queued in order for kerr -J\n",
				finalJob.ID, destClient, finalJob.Archive.BaseName)
		} else {
			fmt.Printf("completed restore job %s on %s (%s, %d file items)\n",
				finalJob.ID, destClient, finalJob.Archive.BaseName, finalJob.RestoredCount)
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
	for _, active := range []bool{
		opts.ForceTUI,
		opts.DumpLevel != -1,
		opts.RestoreObj != "",
		opts.DeleteObj != "",
		opts.QueryMode != "",
		opts.RunJobs,
		opts.RunJobID != "",
		opts.CancelJobID != "",
		opts.PruneOrphans,
		selfTest,
		opts.PeerStdio,
		opts.PeerPriv,
		opts.PeerList,
		opts.PeerAdd != "",
		opts.PeerRemove != "",
		opts.PeerSync,
		opts.PeerPasswd,
	} {
		if active {
			actionCount++
		}
	}
	if actionCount > 1 {
		fmt.Fprintf(os.Stderr, "%s: conflicting action flags specified\n\n", prog)
		printUsage(os.Stderr, prog)
		os.Exit(1)
	}

	cfg, err := LoadConfig(opts.ConfigPath)
	if err != nil {
		if opts.PeerStdio && !isPrivilegedRuntime() && errors.Is(err, os.ErrPermission) {
			cfg = DefaultConfig()
		} else {
			fmt.Fprintf(os.Stderr, "%s: %v\n", prog, err)
			os.Exit(1)
		}
	}
	cfg.ApplyCLI(opts)

	eng := NewEngine(cfg, opts.ConfigPath)
	defer eng.Close()

	ctx, stopSignals := signal.NotifyContext(context.Background(), shutdownSignals()...)
	defer stopSignals()

	if opts.PeerStdio {
		if err := ServePeerStdioStream(ctx, eng, opts.PeerCaller, os.Stdin, os.Stdout); err != nil {
			os.Exit(1)
		}
		return
	}
	if opts.PeerPriv {
		if err := RunPeerPrivOneShot(ctx, eng, os.Stdin, os.Stdout); err != nil {
			fmt.Fprintf(os.Stderr, "%s: %v\n", prog, err)
			os.Exit(1)
		}
		return
	}
	if opts.RunJobID != "" {
		if err := eng.RunJobByID(ctx, opts.RunJobID); err != nil {
			os.Exit(1)
		}
		return
	}

	ttyOut := isTerminal(os.Stderr)
	ansiOut := isANSITerminal(os.Stderr)

	if opts.ForceTUI || actionCount == 0 {
		if !opts.ForceTUI && !isANSITerminal(os.Stdin) {
			printUsage(os.Stderr, prog)
			os.Exit(1)
		}
		if err := eng.ProbeInteractiveLock(ctx); err != nil {
			fmt.Fprintf(os.Stderr, "%s: %v\n", prog, err)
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

	case opts.PeerList:
		if err := runPeerList(ctx, eng); err != nil {
			fmt.Fprintf(os.Stderr, "%s: %v\n", prog, err)
			os.Exit(1)
		}

	case opts.PeerAdd != "":
		if err := runPeerAdd(ctx, eng, opts.PeerAdd, opts.PeerSSHKeyFlag); err != nil {
			fmt.Fprintf(os.Stderr, "%s: peer-add failed: %v\n", prog, err)
			os.Exit(1)
		}

	case opts.PeerRemove != "":
		if err := eng.RemovePeer(opts.PeerRemove, false); err != nil {
			fmt.Fprintf(os.Stderr, "%s: peer-remove failed: %v\n", prog, err)
			os.Exit(1)
		}
		fmt.Printf("%s: removed peer %s from registry (kept any local .escrow backup)\n", prog, opts.PeerRemove)

	case opts.PeerSync:
		synced, errs := eng.SyncAllPeers(ctx)
		fmt.Printf("%s: synchronized with %d peer(s)\n", prog, synced)
		if len(errs) > 0 {
			for _, eStr := range errs {
				fmt.Fprintf(os.Stderr, "  sync error: %s\n", eStr)
			}
			os.Exit(1)
		}

	case opts.PeerPasswd:
		if err := runPeerPasswd(ctx, eng); err != nil {
			fmt.Fprintf(os.Stderr, "%s: peer-passwd failed: %v\n", prog, err)
			os.Exit(1)
		}

	case opts.CancelJobID != "":
		if err := eng.CancelPeerJob(ctx, opts.DestPeer, opts.CancelJobID); err != nil {
			fmt.Fprintf(os.Stderr, "%s: cancel-job failed: %v\n", prog, err)
			os.Exit(1)
		}
		fmt.Printf("%s: cancelled restore job %s\n", prog, opts.CancelJobID)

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
		if ansiOut {
			onProg = func(p DumpProgress) {
				progMu.Lock()
				line := cliFormatDumpProgress(p, tick, cliTermCols(os.Stderr))
				tick++
				cliWriteStatusLine(os.Stderr, line)
				progMu.Unlock()
			}
		}
		meta, changed, err := eng.RunDump(ctx, opts.Mount, opts.DumpLevel, onProg)
		if ansiOut {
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
		if strings.TrimSpace(opts.DestPeer) != "" && strings.TrimSpace(opts.DestPeer) != cfg.EffectiveClient() {
			if err := runRemoteCLIRestore(ctx, eng, opts); err != nil {
				fmt.Fprintf(os.Stderr, "%s: remote restore failed: %v\n", prog, err)
				os.Exit(1)
			}
			return
		}
		if strings.TrimSpace(opts.OriginPeer) != "" && strings.TrimSpace(opts.OriginPeer) != cfg.EffectiveClient() {
			if !eng.HasUnsealedPeer(opts.OriginPeer) {
				if _, kErr := eng.EnsureKeyForClient(opts.OriginPeer, false); kErr != nil && isTerminal(os.Stdin) {
					pass, pErr := readCLIPassphrase(fmt.Sprintf("Pool Escrow Passphrase for %s: ", opts.OriginPeer))
					if pErr != nil {
						fmt.Fprintf(os.Stderr, "%s: %v\n", prog, pErr)
						os.Exit(1)
					}
					if _, uErr := eng.UnsealPeerIntoSession(ctx, opts.OriginPeer, pass); uErr != nil {
						fmt.Fprintf(os.Stderr, "%s: %v\n", prog, uErr)
						os.Exit(1)
					}
				}
			}
		}
		if strings.TrimSpace(opts.Mount) == "" && !filepath.IsAbs(strings.TrimSpace(opts.RestoreDst)) {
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
				if lastState != JobThawing || !ansiOut {
					if ansiOut {
						cliClearStatusLine(os.Stderr)
					}
					fmt.Fprintf(os.Stderr, "%s: [%s] %s — polling every 15m...\n",
						time.Now().Format(time.RFC3339), j.Archive.BaseName, j.Message)
				}
				lastState = j.Status
				return
			}
			lastState = j.Status
			if ansiOut {
				line := cliFormatRestoreProgress(j, tick, cliTermCols(os.Stderr))
				tick++
				cliWriteStatusLine(os.Stderr, line)
			}
		}
		archiveArg := opts.RestoreObj
		if strings.TrimSpace(opts.OriginPeer) != "" && !strings.Contains(archiveArg, "/") {
			archiveArg = strings.TrimSpace(opts.OriginPeer) + "/" + archiveArg
		}
		err := eng.RunCLIRestore(ctx, opts.TargetSlot, archiveArg, opts.Mount, opts.Tier, opts.RestoreDst, opts.RestorePaths, opts.RestoreChain, onProg)
		if ansiOut {
			cliClearStatusLine(os.Stderr)
		}
		if err != nil {
			if IsAlreadyRunningErr(err) {
				fmt.Fprintf(os.Stderr, "%s: %v\n", prog, err)
			} else {
				fmt.Fprintf(os.Stderr, "%s: restore failed: %v\n", prog, err)
			}
			os.Exit(1)
		}
		if ttyOut {
			destDisp := opts.Mount
			if opts.RestoreDst != "" {
				destDisp = opts.RestoreDst
			}
			if len(opts.RestorePaths) > 0 {
				fmt.Printf("%s: restore verified and committed (%d selective path(s)) to %s\n",
					prog, len(opts.RestorePaths), destDisp)
			} else {
				fmt.Printf("%s: restore verified and committed to %s\n", prog, destDisp)
			}
		}

	case opts.RunJobs:
		if err := eng.RunPeriodicJobs(ctx); err != nil {
			fmt.Fprintf(os.Stderr, "%s: job poll error: %v\n", prog, err)
			os.Exit(1)
		}

	case opts.PruneOrphans:
		if err := runPrune(ctx, eng, targetSlot(opts)); err != nil {
			if IsAlreadyRunningErr(err) {
				fmt.Fprintf(os.Stderr, "%s: %v\n", prog, err)
			} else {
				fmt.Fprintf(os.Stderr, "%s: prune error: %v\n", prog, err)
			}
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

func targetSlot(opts CLIOptions) int {
	return opts.TargetSlot
}
