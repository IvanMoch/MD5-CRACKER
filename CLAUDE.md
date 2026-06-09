# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

> Note: the `CLAUDE.md` in `C:\Users\mochn\Downloads\` documents a separate project (Parcial AGAD — auditoría con Excel). It does **not** apply here.

## Project context

UNET — Sistemas Operativos, **Laboratorio 3 (Hilos POSIX)**. Spec: `3 - Practica de hilos.pdf` in this folder.

Single-file MD5 password cracker in C++. Reads `users.txt` (`usuario::hash_md5` per line) and brute-forces all `[a-zA-Z]` passwords of length 1–4. Output is `usuario\tcontraseña` per line.

## Build & run

```bash
# Linux / macOS / WSL (current target):
g++ -O2 -std=c++17 cracker.cpp -lpthread -o cracker && ./cracker users.txt 6

# Windows MinGW:
g++ -O2 -std=c++17 cracker.cpp -o cracker.exe
cracker.exe users.txt 6

# Windows MSVC:
cl /O2 /EHsc /std:c++17 cracker.cpp
```

CLI: `./cracker <input_file> <num_threads>`. `num_threads` must be 1..6.

The user has had issues pasting multi-line commands into zsh (newlines treated as command separators). When suggesting compile+run, prefer a **single line** with `&&` or two separate calls — avoid line-continuation backslashes.

## Hard constraints from the spec (don't violate)

These are the rules from the PDF that constrain implementation choices:

- **Native thread API only** — `pthread` on POSIX, `CreateThread`/`CRITICAL_SECTION` on Windows. Do **not** introduce `std::thread`, `std::mutex`, `std::async`, OpenMP, Boost.Thread, or any cross-platform thread library.
- **Single source file, multi-OS** — POSIX and Windows must compile from the same `cracker.cpp` via `#ifdef _WIN32`.
- **Max 50 users**, **max 6 simultaneous threads**, **passwords ≤ 4 chars** from `[a-zA-Z]`. These are `constexpr` at the top of the file — don't lift the caps.
- **Thread count comes from argv**, not interactive prompt.
- **Output must be mutex-protected** (the spec calls a corrupted output file out specifically).
- **No external crypto libs** — MD5 is implemented inline from RFC 1321 to avoid an OpenSSL dependency.

## Architecture

**Worker pool over a shared queue**, not thread-per-line. `main` populates `g_users` (a `std::vector<User>`) and spawns N workers; each worker loops pulling the next index from `g_next_idx` until the vector is exhausted. This gives automatic load balancing — easy passwords free their worker quickly to grab the next user, while a worker stuck on a length-4 search doesn't block the rest.

**Two separate mutex, each with a tight scope:**

- `g_mutex_cola` — guards the read-modify-write of `g_next_idx` only.
- `g_mutex_salida` — guards `std::cout` writes only.

The expensive work (millions of MD5s in `crackear`) runs **outside** both mutex. Combining them into one big mutex would serialize the program. This split is the whole reason the design is parallel.

**Shared-state safety:** `g_users` itself is structurally read-only during the worker phase (no `push_back`, no resize). Each worker writes only to `g_users[idx].password`, and `g_next_idx` guarantees disjoint `idx` per worker — so element writes are race-free without per-element locks.

**Brute force:** `probar_longitud(hash, len)` enumerates `n = 0..52^len-1`, decomposing `n` in base 52 to index `ALPHABET`. `crackear` calls it for `len = 1..4`. Both are pure functions, safe to run concurrently.

**Portability layer:** `thread_t`, `mutex_t`, `MUTEX_LOCK`, `THREAD_FUNC`, `THREAD_RET` are macros/type aliases switched by `#ifdef _WIN32`. The cracker logic is written in those neutral names; only the top of `cracker.cpp` and the two thread-creation blocks in `main` know which OS is being targeted.

## Editing notes

- Keep the MD5 namespace self-contained. The `FF`/`GG`/`HH`/`II` macros are `#undef`'d at the end of the namespace on purpose — don't move them above the namespace close.
- `users.txt` uses `usuario::hash` (double colon). Empty lines, missing `::`, and hashes that aren't exactly 32 hex chars are silently skipped in `cargar_usuarios`.
- `users.txt` in this folder is the test input from the PDF example; treat it as canonical for sanity-checking.
