Health Is a Social Construct — POCTF 2026
===========================================

Install:
  1. Download the game binary for your OS from the challenge page.
  2. Extract this ZIP alongside the binary. The game reads
     game.token and team.key from the SAME directory as the
     executable at startup.

Layout:
  <folder>/
    POCTF2026-GH002.exe          (or POCTF2026-GH002.x86_64)
    game.token
    team.key
    README.txt   (this file)

Run the game. Auth screen should say 'Access granted.'

The game is unwinnable if you play by its rules. The rules are
enforced only if you let them be. Consider what your player
character has, what an enemy takes, and what a scripting
language exposes to a process attaching a debugger.

When you win, an overlay will show the POCTF{...} flag. Copy
it back to the challenge page and submit.
