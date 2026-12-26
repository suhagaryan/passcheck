# passcheck

A command-line tool that estimates how easy a password is to guess. It can also check whether the password appears in known breaches, without sending the password anywhere.

**Level:** beginner. **Needs:** Python 3.10 or later, with no other packages.

## Use

```bash
python3 passcheck.py              # check a password offline
python3 passcheck.py --breach     # also check known breaches
python3 passcheck.py --generate 20
```

The password is typed at a hidden prompt. It is never accepted as a command-line argument, because arguments can end up in shell history and process lists.

Exit codes: `0` acceptable, `1` weak or breached, `2` error.

## How it works

1. Finds predictable parts: common words, simple swaps such as `P@ssw0rd`, sequences, repeats, keyboard runs and years.
2. Gives those parts a low cost, because attackers try them first.
3. Adds the cost of the remaining characters to get an estimate in bits.

The breach check uses [Have I Been Pwned](https://haveibeenpwned.com/API/v3#PwnedPasswords). Only the first five characters of the password's SHA-1 hash are sent. The matching is done on your computer.

## Limits

The estimate is a guide, not a guarantee. The built-in word list is short and mostly English, so names and local words may be rated too highly.

## Test

```bash
python3 -m unittest -v
```

## License

MIT. See `LICENSE`.
