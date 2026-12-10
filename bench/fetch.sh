#!/usr/bin/env bash
# Radon 2 benchmark: fetch pinned third-party targets into bench/src.
# Downloads from GitHub: cJSON and libpng at fixed tags.
set -euo pipefail
cd "$(dirname "$0")"
mkdir -p src

fetch() { # fetch <dir> <url> <tag>
    if [ -d "src/$1/.git" ]; then
        echo "[*] $1 already present"
        return
    fi
    echo "[*] cloning $2 @ $3"
    git clone --quiet --depth 1 --branch "$3" "$2" "src/$1"
    echo "    commit $(git -C "src/$1" rev-parse HEAD)"
}

fetch cjson https://github.com/DaveGamble/cJSON.git v1.7.18
fetch libpng https://github.com/pnggroup/libpng.git v1.6.44
