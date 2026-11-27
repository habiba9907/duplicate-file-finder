# Duplicate File Finder

A fast C++17 command-line tool that scans a folder and finds duplicate files, then reports how much disk space they waste. Files are compared by their SHA-256 hash, and the hashing runs on multiple threads. It uses only the C++ standard library, so there is nothing to install.

## Features
- Scans a folder and all its subfolders
- Compares by content (SHA-256), not by file name
- Skips files with a unique size, so only possible duplicates get hashed
- Multithreaded hashing (uses all CPU cores by default)
- Reads files in 1 MB chunks, so huge files do not fill the RAM
- Reports duplicate groups, wasted space, threads used and total time
- Skips symlinks, empty files and files it has no permission to read

## Requirements
- A C++17 compiler (g++ 8+ or newer, MSVC 2019+)
- Windows, macOS or Linux

## Build
    g++ -std=c++17 -O2 -pthread duplicate_finder.cpp -o duplicate_finder

## Usage
    ./duplicate_finder <folder>
    ./duplicate_finder <folder> --threads 4

| Option | What it does |
|---|---|
| `<folder>` | The folder to scan (required) |
| `--threads N` | Number of hashing threads. Default: all CPU cores |

## Example output
    > duplicate_finder.exe C:\Users\hp\Desktop\test
    Scanned 4 files, 3 need hashing (same size as another file)

    [333.36 KB x 3]  sha256=4f8cdefdb658...
       C:\Users\hp\Desktop\test\habiba-CV - Copy (2).pdf
       C:\Users\hp\Desktop\test\habiba-CV - Copy.pdf
       C:\Users\hp\Desktop\test\habiba-CV.pdf

    ==============================
    Duplicate groups : 1
    Wasted space     : 666.73 KB
    Threads used     : 8
    Time             : 0.04 s

## How it works
1. **Group by size.** The folder is walked recursively and files are grouped by size. A file with a unique size cannot have a duplicate.
2. **Hash the candidates.** Only files that share a size with another file are hashed with SHA-256, in parallel. Each thread takes the next file in line, so no two threads touch the same result.
3. **Group by hash.** Files with the same hash are reported as duplicates. One copy of each group counts as the original, and the rest count as wasted space.

## Notes
- The tool only reports duplicates. It never deletes or moves anything.
- Identical SHA-256 hashes mean identical content for any practical purpose.

## About
Learning project. I wrote most of the code myself and used Claude (AI) to help with errors I did not fully understand yet.
