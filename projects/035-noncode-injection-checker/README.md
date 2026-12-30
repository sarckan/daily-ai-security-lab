# 035 · Noncode Injection Checker

▶ **Watch the 30-second demo:** [demo.mp4](demo.mp4)

**Category:** Security · **Language:** Python 3.11+ · **Dependencies:** none (standard library)

`noncode-check` asks one precise question about every slot in a SQL string template: **does untrusted input always stay inside a single closed value?** It fills each slot with textbook adversarial probes, passes them through the filling function you declare (`quote_escape`, `int_cast`, an allowlist, ...), tokenises the resulting query and compares it with a benign filling. If the probe's characters land inside exactly one string or number literal and every other token is unchanged, the slot is SAFE. If not, it is INJECTABLE, and you get the probe and the token diff as a witness.

## Why it matters

Most injection checks ask "was a sanitiser called?" or "is the input quoted?". Both miss real bugs: a raw value in a numeric position (`age > {age}`) or in `ORDER BY` is never quoted, and quote doubling that is correct in standard SQL breaks under MySQL's backslash escapes. A structural definition avoids guessing: Ray & Ligatti (POPL 2012) define code injection as untrusted input contributing anything other than a closed value (a literal) to the output program, building on Su & Wassermann (POPL 2006). This tool turns that definition into a small, testable check. It relates to my PhD research on formal verification of generated code, where "the input stays a value" is exactly the kind of property you want to state and check rather than hope for.

## How it works

1. **Lex.** A hand-written SQL lexer splits the query into `KEYWORD`, `IDENT`, `STRING`, `NUMBER`, `OP`, `PUNCT`, `COMMENT` and `ERROR` (unterminated) tokens. Doubled quotes stay inside a string, `--` inside a string is not a comment, `-5` after an operator is one number, and in the `backslash` dialect `\'` does not close a string.
2. **Fill.** Each slot gets a benign value (`1`, `x`, or the first allowlist entry). Then, one slot at a time, each of the **10 probes** goes through that slot's filler:

   `1 OR 1=1` · `' OR '1'='1` · `x' --` · `x'; DROP TABLE users; --` · `1; DELETE FROM users` · `1 --` · `x/**/OR/**/1=1` · `\' OR 1=1 --` · `x\` · `1) OR (1=1`

   A filler may reject a probe (`int_cast` on `1 OR 1=1`, an allowlist miss); a rejected probe never reaches the query.
3. **Compare.** The probe is *contained* when the token kinds match the benign query one for one, the inserted characters sit inside exactly one `STRING` or `NUMBER` token, and every other token has the same text. Anything else (new keywords, a comment, a closed-early string, an unterminated literal) is an escape.
4. **Verdict.** A slot is SAFE when no probe escapes, INJECTABLE otherwise, with the first escaping probe, the filled query and the token diff (`+` added, `-` removed tokens).

| Filler | What it does |
|---|---|
| `raw` | inserts the value as is |
| `quote_escape` | doubles `'` (correct for standard SQL strings) |
| `int_cast` | `str(int(value))`, rejects anything else |
| `allowlist:a,b` | accepts only the listed values |
| `backslash_escape` | escapes `\` then `'` with a backslash |
| `broken_backslash` | escapes `'` but forgets `\` (a deliberately broken escaper) |

## How to run

```bash
cd projects/035-noncode-injection-checker
python noncode_check.py examples/users_query.spec
python -m pytest -q
```

A spec file is a template plus one line per slot:

```text
template: SELECT * FROM users WHERE name = '{name}' AND age > {age} ORDER BY {col}
dialect: standard
name = quote_escape
age = raw
col = raw
```

Or inline: `python noncode_check.py --template "SELECT 1 WHERE a = {a}" --slot a=int_cast`.
Options: `--dialect {standard,backslash}`, `--json`.
Exit codes: `0` all slots SAFE, `1` at least one slot INJECTABLE, `2` bad spec or unknown filler.

## Example output

```text
$ python noncode_check.py examples/users_query.spec
template: SELECT * FROM users WHERE name = '{name}' AND age > {age} ORDER BY {col}
dialect: standard, probes per slot: 10
  SAFE       {name} via quote_escape (0/10 probes escaped, 0 rejected)
  INJECTABLE {age} via raw (10/10 probes escaped, 0 rejected)
    witness: 1 OR 1=1
    query:   SELECT * FROM users WHERE name = '1' AND age > 1 OR 1=1 ORDER BY 1
    tokens:  + KEYWORD:OR + NUMBER:1 + OP:= + NUMBER:1
  INJECTABLE {col} via raw (10/10 probes escaped, 0 rejected)
    witness: 1 OR 1=1
    query:   SELECT * FROM users WHERE name = '1' AND age > 1 ORDER BY 1 OR 1=1
    tokens:  + KEYWORD:OR + NUMBER:1 + OP:= + NUMBER:1
2/3 slots INJECTABLE
```

After the fix (`age = int_cast`, `col = allowlist:name,age`):

```text
$ python noncode_check.py examples/users_query_fixed.spec
...
  SAFE       {name} via quote_escape (0/10 probes escaped, 0 rejected)
  SAFE       {age} via int_cast (0/10 probes escaped, 10 rejected)
  SAFE       {col} via allowlist:name,age (0/10 probes escaped, 10 rejected)
0/3 slots INJECTABLE
```

And the dialect trap (`examples/mysql_escape.spec`): quote doubling is not enough when backslashes escape:

```text
  INJECTABLE {title} via quote_escape (2/10 probes escaped, 0 rejected)
    witness: \' OR 1=1 --
    query:   SELECT id FROM notes WHERE title = '\'' OR 1=1 --' AND owner = '1'
  SAFE       {owner} via backslash_escape (0/10 probes escaped, 0 rejected)
```

## Limitations & ideas

- A probe set shows the presence of an escape, not its absence: SAFE means "no probe escaped". A symbolic complement (encode the lexer's literal-closing condition for each filler in Z3 string theory and ask for any escaping input) would turn SAFE into a proof for that filler.
- The lexer is a small SQL subset: no dollar-quoting, `E'...'` strings, nested comments or vendor keywords.
- An allowlist is treated as trusted output; the check does not inspect what the allowed values themselves mean.
- Parameterised queries remain the real fix; this tool is for auditing the places where string building still exists (dynamic `ORDER BY`, legacy code, generated code reviews).
- Ideas: read templates straight out of Python f-strings with `ast`, more dialects (PostgreSQL, SQLite), shell and HTML contexts with the same "closed value" rule.

## Reference

- J. Ray, J. Ligatti. *Defining Code-Injection Attacks.* POPL 2012.
- Z. Su, G. Wassermann. *The Essence of Command Injection Attacks in Web Applications.* POPL 2006.
