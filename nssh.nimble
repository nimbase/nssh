# Package

version       = "0.1.0"
author        = "George Lemon"
description   = "Pure Nim SSH client and server"
license       = "MIT"
srcDir        = "src"


# Dependencies

requires "nim >= 2.2.10"
requires "nimcypher >= 0.2.1"
requires "bigints >= 1.0.0"

requires "powpow >= 0.1.12"
requires "archive >= 0.1.0" ## only compiled with -d:nsshCompression
