package main

import (
	"crypto/rand"
	"encoding/hex"
	"flag"
	"fmt"
	"log"
	"os"
	"os/signal"
	"path/filepath"
	"syscall"

	"github.com/ash7x/kernelkult-c2/internal/cli"
)

// loadOrCreateToken reads a token from the environment, or generates a new one.
func loadOrCreateToken(envKey string) string {
	if val := os.Getenv(envKey); val != "" {
		return val
	}
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		log.Fatalf("[!] Failed to generate token: %v", err)
	}
	return hex.EncodeToString(b)
}

// loadOrCreateMasterKey reads or creates the AES-256 master key used to encrypt
// RSA private keys at rest. The key is persisted in keys/master.key (chmod 0600).
// Fix #3: This key is never stored in the database.
func loadOrCreateMasterKey(root string) []byte {
	keyPath := filepath.Join(root, "keys", "master.key")
	os.MkdirAll(filepath.Join(root, "keys"), 0700)

	// Try to load existing key
	if data, err := os.ReadFile(keyPath); err == nil && len(data) == 32 {
		return data
	}

	// Generate new 32-byte master key
	key := make([]byte, 32)
	if _, err := rand.Read(key); err != nil {
		log.Fatalf("[!] Failed to generate master key: %v", err)
	}
	if err := os.WriteFile(keyPath, key, 0600); err != nil {
		log.Fatalf("[!] Failed to write master key: %v", err)
	}
	log.Printf("[+] Master key generated and saved: %s", keyPath)
	return key
}

func main() {
	// The project root is where the binary is run from, or can be overridden.
	projectRoot := flag.String("root", "", "Project root directory (auto-detected if empty)")
	port := flag.Int("port", 5000, "Initial port preference (can be changed in console)")
	flag.Parse()

	root := *projectRoot
	if root == "" {
		// Auto-detect project root
		cwd, _ := os.Getwd()

		// 1. If we are in the 'c2' directory, the parent is root
		if filepath.Base(cwd) == "c2" {
			root = filepath.Dir(cwd)
		} else if _, err := os.Stat(filepath.Join(cwd, "c2")); err == nil {
			// 2. If 'c2' exists in current dir, we are in root
			root = cwd
		} else {
			// 3. Fallback to current working directory
			root = cwd
		}
	}

	console := cli.NewConsole(root)
	if *port != 5000 {
		console.SetInitialPort(*port)
	}

	// Setup signal handling for graceful cleanup
	sigChan := make(chan os.Signal, 1)
	signal.Notify(sigChan, os.Interrupt, syscall.SIGTERM)
	go func() {
		<-sigChan
		fmt.Println("\n[*] Received interrupt signal. Cleaning up...")
		console.Cleanup()
		os.Exit(0)
	}()

	console.Run()
}
