# Third-Party Notices

## `analyzer.zip` — CAPEv2 Analyzer Framework

`analyzer.zip` bundles the guest-side analyzer framework from the
**[CAPEv2](https://github.com/kevoreilly/CAPEv2)** project (Config And Payload
Extraction), including:

- `analyzer.py` and the `lib/`, `modules/`, `prescripts/` analysis harness
- `capemon.dll` and `loader.exe` (real API-hooking / DLL injection engine)
- Auxiliary tools: `bin/procmon.pmc`, `bin/psexec.exe`, `bin/autoit3.exe`,
  `bin/geckodriver.exe`, `bin/signtool.exe`
- `data/yara/` — the CAPEv2 community YARA ruleset for malware family
  detection (AgentTesla, DarkGate, BumbleBee, and others)

CAPEv2 is licensed under the **GNU General Public License v3.0 (GPL-3.0)**.
A full copy of the GPL-3.0 text is available at
<https://www.gnu.org/licenses/gpl-3.0.html>.

SandTrap redistributes this component unmodified (aside from repackaging into
`analyzer.zip` for extraction into a per-run sandbox workspace) as a
functional dependency: it is the actual API-hooking engine SandTrap injects
into detonated samples. If you extract and inspect `analyzer.zip`, its
contents remain governed by CAPEv2's own GPL-3.0 license and copyright
notices, independent of the MIT license covering SandTrap's own orchestration
code (see `LICENSE`).

All credit for the analyzer/hooking engine itself belongs to the CAPEv2
project and its contributors. If you build on or redistribute SandTrap
further, you must continue to satisfy CAPEv2's GPL-3.0 obligations for the
`analyzer.zip` component.

## Bundled Python Wheels / Embedded Libraries (`libs/`, `wheels/`)

For fully offline setup, `libs/` and `wheels/` may contain vendored copies of
third-party PyPI packages (e.g. `psutil`, `requests`, `pymongo`, `pytest` and
their dependencies). Each retains its own upstream license (see that
package's `PKG-INFO`/`METADATA` inside `libs/<package>-*.dist-info/`). None of
these are modified by SandTrap.
