package main

import (
	"bytes"
	"flag"
	"fmt"
	"os"
	"runtime"

	"github.com/hwyc888/sslmanger/internal/backup"
)

func main() {
	if len(os.Args) < 2 {
		usage()
		os.Exit(2)
	}
	var err error
	switch os.Args[1] {
	case "backup":
		err = runBackup(os.Args[2:])
	case "restore":
		err = runRestore(os.Args[2:])
	case "rotate-key":
		err = runRotateKey(os.Args[2:])
	default:
		usage()
		os.Exit(2)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "sslguard-backup:", err)
		os.Exit(1)
	}
}

func runBackup(args []string) error {
	flags := flag.NewFlagSet("backup", flag.ContinueOnError)
	dataDir := flags.String("data-dir", "./data", "SSLGuard data directory")
	output := flags.String("output", "", "destination encrypted backup file")
	passphraseFile := flags.String("passphrase-file", "", "file containing the backup passphrase")
	if err := flags.Parse(args); err != nil {
		return err
	}
	if *output == "" || *passphraseFile == "" {
		return fmt.Errorf("backup requires --output and --passphrase-file")
	}
	passphrase, err := readPassphraseFile(*passphraseFile)
	if err != nil {
		return err
	}
	defer zeroBytes(passphrase)
	if err := backup.Create(*dataDir, *output, passphrase); err != nil {
		return err
	}
	fmt.Printf("Encrypted backup created: %s\n", *output)
	return nil
}

func runRestore(args []string) error {
	flags := flag.NewFlagSet("restore", flag.ContinueOnError)
	backupFile := flags.String("backup", "", "encrypted backup file")
	targetDir := flags.String("target-dir", "", "new, non-existing restore directory")
	passphraseFile := flags.String("passphrase-file", "", "file containing the backup passphrase")
	if err := flags.Parse(args); err != nil {
		return err
	}
	if *backupFile == "" || *targetDir == "" || *passphraseFile == "" {
		return fmt.Errorf("restore requires --backup, --target-dir and --passphrase-file")
	}
	passphrase, err := readPassphraseFile(*passphraseFile)
	if err != nil {
		return err
	}
	defer zeroBytes(passphrase)
	if err := backup.Restore(*backupFile, *targetDir, passphrase); err != nil {
		return err
	}
	fmt.Printf("Restored SSLGuard data to: %s\n", *targetDir)
	return nil
}

func runRotateKey(args []string) error {
	flags := flag.NewFlagSet("rotate-key", flag.ContinueOnError)
	dataDir := flags.String("data-dir", "./data", "current SSLGuard data directory")
	targetDir := flags.String("target-dir", "", "new data directory with the rotated Vault key")
	backupOutput := flags.String("backup-output", "", "destination encrypted pre-rotation backup file")
	passphraseFile := flags.String("passphrase-file", "", "file containing the backup passphrase")
	if err := flags.Parse(args); err != nil {
		return err
	}
	if *targetDir == "" || *backupOutput == "" || *passphraseFile == "" {
		return fmt.Errorf("rotate-key requires --target-dir, --backup-output and --passphrase-file")
	}
	passphrase, err := readPassphraseFile(*passphraseFile)
	if err != nil {
		return err
	}
	defer zeroBytes(passphrase)
	if err := backup.RotateVaultKey(*dataDir, *targetDir, *backupOutput, passphrase); err != nil {
		return err
	}
	fmt.Printf("Vault key rotated. New data directory: %s\n", *targetDir)
	fmt.Printf("Pre-rotation encrypted backup: %s\n", *backupOutput)
	return nil
}

func readPassphraseFile(path string) ([]byte, error) {
	info, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, fmt.Errorf("passphrase file must be a regular file")
	}
	if runtime.GOOS != "windows" && info.Mode().Perm()&0077 != 0 {
		return nil, fmt.Errorf("passphrase file permissions must be 0600 or stricter")
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	trimmed := bytes.TrimRight(raw, "\r\n")
	if len(trimmed) < 12 {
		zeroBytes(raw)
		return nil, fmt.Errorf("passphrase file must contain at least 12 bytes")
	}
	value := append([]byte(nil), trimmed...)
	zeroBytes(raw)
	return value, nil
}

func zeroBytes(value []byte) {
	for i := range value {
		value[i] = 0
	}
}

func usage() {
	fmt.Fprintln(os.Stderr, "Usage:")
	fmt.Fprintln(os.Stderr, "  sslguard-backup backup --data-dir DIR --output FILE --passphrase-file FILE")
	fmt.Fprintln(os.Stderr, "  sslguard-backup restore --backup FILE --target-dir NEW_DIR --passphrase-file FILE")
	fmt.Fprintln(os.Stderr, "  sslguard-backup rotate-key --data-dir DIR --target-dir NEW_DIR --backup-output FILE --passphrase-file FILE")
}
