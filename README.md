# Sentinel

**A command-line password security toolkit, written in C# / .NET 9.**

![.NET](https://img.shields.io/badge/.NET-9.0-512BD4?logo=dotnet&logoColor=white)
![C#](https://img.shields.io/badge/C%23-13-239120?logo=csharp&logoColor=white)
![Tests](https://img.shields.io/badge/tests-21%20passing-2EA043)
![License](https://img.shields.io/badge/license-MIT-blue)

Sentinel is a fast, dependency-free CLI that demonstrates the core ideas of
password security: it scores how strong a password is, generates strong ones,
hashes text, and shows how weak passwords fall to a dictionary attack. Every
feature is backed by a real algorithm — and by an automated test suite.

![Sentinel terminal demo](docs/sentinel-demo.gif)

---

## Features

| Command | What it does |
|---------|--------------|
| `analyze <password>` | Scores strength from character variety and **information entropy**, estimates crack time, and flags leaked passwords |
| `generate [length]` | Creates a strong password using a **cryptographically secure** RNG |
| `hash <text>` | Shows the **SHA-256** and **MD5** digests of any text |
| `crack <sha256-hash>` | Runs a **dictionary attack** against a hash using a common-password list |

---

## Examples

```
$ sentinel analyze 123456
PASSWORD ANALYSIS
-----------------
  length        : 6
  character set : digits
  search pool   : 10 symbols
  entropy       : 19.9 bits
  est. crack    : instantly (listed in public password dumps)
  WARNING       : found in public leaked-password lists!
  verdict       : Critical (0/4)
```

```
$ sentinel analyze 'Tr0ub4dor&3-Winter'
PASSWORD ANALYSIS
-----------------
  length        : 18
  character set : lowercase, uppercase, digits, symbols
  search pool   : 94 symbols
  entropy       : 118 bits
  est. crack    : millions of years (effectively uncrackable)
  verdict       : Excellent (4/4)
```

```
$ sentinel crack 8d969eef6ecad3c29a3a629280e686cf0c3f5d5a86aff3ca12020c923adc6c92
DICTIONARY ATTACK
-----------------
  target   : 8d969eef6ecad3c29a3a629280e686cf0c3f5d5a86aff3ca12020c923adc6c92
  wordlist : 50 common passwords
  CRACKED  : "123456"  (after 1 guess)
  verdict  : unsafe - this password appears in public wordlists.
```

---

## Security concepts demonstrated

- **Information entropy** — strength is measured as `length x log2(pool size)`,
  the standard way to quantify how large a password's search space is.
- **Cryptographically secure randomness** — `generate` uses
  `RandomNumberGenerator`, never `System.Random`, and a Fisher-Yates shuffle.
- **Hashing** — SHA-256 for integrity, with MD5 included only to show why a
  broken hash must never be used for passwords.
- **Dictionary attacks** — `crack` hashes common passwords one by one to
  recover a match, exactly as an attacker would against a leaked database.

---

## Getting started

Requires the **.NET 9 SDK**.

```bash
# Clone
git clone https://github.com/Deniz3448/Sentinel.git
cd Sentinel

# Run
dotnet run --project src/Sentinel -- analyze "my-password"
dotnet run --project src/Sentinel -- generate 20
dotnet run --project src/Sentinel -- help
```

To produce a standalone executable:

```bash
dotnet publish src/Sentinel -c Release
```

---

## Running the tests

```bash
dotnet test
```

The xUnit suite has **21 tests** covering the hashing service, the password
analyzer, the secure generator and the dictionary attacker.

---

## Project structure

```
Sentinel/
├── Sentinel.sln
├── src/Sentinel/
│   ├── Program.cs              # entry point
│   ├── Cli/
│   │   ├── CommandRouter.cs    # argument parsing and command dispatch
│   │   └── ConsoleStyle.cs     # coloured console output helpers
│   └── Security/
│       ├── HashService.cs      # SHA-256 / MD5 hashing
│       ├── PasswordAnalyzer.cs # entropy-based strength scoring
│       ├── PasswordGenerator.cs# cryptographically secure generation
│       ├── DictionaryAttacker.cs # hash-cracking via a wordlist
│       └── CommonPasswords.cs  # built-in leaked-password list
└── tests/Sentinel.Tests/       # xUnit test suite
```

The `Security` namespace contains pure, UI-free logic, which is what makes the
whole toolkit straightforward to unit test.

---

## License

Released under the [MIT License](LICENSE).
