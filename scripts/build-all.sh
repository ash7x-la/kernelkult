#!/bin/bash
set -e

# KernelKult Unified Build Script
# Designed by ash7x

# Ensure dist directory exists
mkdir -p dist

echo "[*] Building C2 server (Go)..."
cd c2
go build -o ../dist/kernelkult-c2 ./cmd/kernelkult-c2/main.go
cd ..

echo "[*] Building Agent (Rust - Release)..."
cd agent
cargo build --release
cp target/release/kernelkult-agent ../dist/agent-linux
cd ..

echo "[*] Building Builder (Rust - Release)..."
cd builder
cargo build --release
cp target/release/kernelkult-builder ../dist/builder-linux
cd ..

echo "[+] Done. All binaries are in the dist/ directory."
ls -la dist/
