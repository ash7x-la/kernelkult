package main

import (
	"flag"
	"fmt"
	"log"
	"net/http"

	"os"
	"os/signal"
	"path/filepath"
	"syscall"
	"time"

	"github.com/ash7x/kernelkult-c2/internal/agent"
	"github.com/ash7x/kernelkult-c2/internal/cli"
	"github.com/ash7x/kernelkult-c2/internal/server"
)

func main() {
	// The project root is where the binary is run from, or can be overridden.
	projectRoot := flag.String("root", "", "Project root directory (auto-detected if empty)")
	port := flag.Int("port", 5000, "Port to run the C2 server on")
	runServer := flag.Bool("server", false, "Run the C2 server headlessly")
	flag.Parse()

	root := *projectRoot
	if root == "" {
		// Auto-detect: binary is expected to be in dist/ or project root
		exe, _ := os.Executable()
		dir := filepath.Dir(exe)
		// Check if we're in dist/
		if filepath.Base(dir) == "dist" {
			root = filepath.Dir(dir)
		} else {
			root, _ = os.Getwd()
		}
	}

	if *runServer {
		// Run in headless server mode
		dbPath := filepath.Join(root, "kernelkult.db")
		db, err := agent.InitDB(dbPath)
		if err != nil {
			log.Fatalf("[!] Database initialization failed: %v", err)
		}
		defer db.Close()

		srv := server.NewServer(db)
		os.MkdirAll(filepath.Join(root, "offerings"), 0755)

		// Start health check worker
		go func() {
			ticker := time.NewTicker(60 * time.Second)
			defer ticker.Stop()
			for range ticker.C {
				pruned, err := db.PruneStaleAgents(5 * time.Minute)
				if err == nil && pruned > 0 {
					log.Printf("[*] Pruned %d stale agent(s)", pruned)
				}
			}
		}()

		addr := fmt.Sprintf("0.0.0.0:%d", *port)
		log.Printf("[*] C2 API Server running on %s", addr)
		if err := http.ListenAndServe(addr, srv.Router); err != nil {
			log.Fatalf("[!] HTTP server error: %v", err)
		}
		return // Server loop
	}

	console := cli.NewConsole(root)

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
