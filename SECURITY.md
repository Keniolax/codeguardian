# Security policy

## Supported versions

| Version | Takes reports |
|---|---|
| `0.1.0` | yes |

`codeguardian --version` prints the version you run. Fixes go into `main`. No time to answer or
to fix a report is promised.

## How to report a problem

Send an email to devheadx@gmail.com. Do not open a public issue for a problem that someone
could use against a person who runs the tool.

Put in the report:

- the version and the command you ran;
- an input that shows the problem, made up or taken from `fixtures/` (never a real account ID,
  key, token or export);
- what the tool did, and what you expected it to do.

## What counts as a security problem in the tool

CodeGuardian reads files, exports and feed records that come from an estate, and an attacker can
set much of that text. These are problems in the tool:

- an input that makes a command hang, stop with a traceback, or read less than was there
  without saying so;
- text from the estate that the output shows as the tool's own: a line, a field, a finding, a
  terminal escape code, or, for version 1, a link, image or mention in a pull-request comment;
- a fact that could not be read and that the output shows as safe;
- an export that runs a call that is not on its read-only list, or that writes to the estate;
- a credential that reaches a part of the tool that should hold none;
- data that leaves the machine without the notice that `explain` gives;
- an answer of `serve` to a request without its token, or with a `Host` header that does not
  name it, or an answer that a browser can run as a page;
- a page of `console` that shows text from the estate as markup, an answer of it to a request
  whose `Host` header does not name it, or a question that it takes from another site's page.

A finding about your own estate is what the tool reports, not a problem in it.

## How the tool is built

- All text from the environment is data. It is stored as data, never read as an instruction,
  and escaped wherever it is shown.
- Rules decide, and a model only explains. A model's answer is joined to findings by ID. It
  cannot open, close or change a finding, and it has no tool and no credential.
- What could not be read is marked "not evaluated" and shows in the output.
- A response plan is printed for a person to review. No code path runs an action.
- The core holds no credential. Only the export package starts a process, and only for a
  command on its read-only list.
- Time comes from the data, or from the clock that the command line gives the logic: `--now`,
  else the system clock.

The [operator guide](docs/operator-guide.md) lists every call each export may make, and the
permissions each source needs. The [changelog](CHANGELOG.md) lists the security fixes of each
version.
