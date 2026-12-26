# User guide

Follow a pickup code from a phone to a parcel locker. Find out who could
read it and what stops someone from using it twice. Start with
[the model](model.md) or open the [example](repo:examples/quickstart.py).

## Working directory

Use Python 3.12 or newer and the same version of ThreatWeaver as these pages.
The package to install is `threatweaverlib`, the one to import `threatweaver`.
The first candidate on PyPI (0.1.0-rc.1) is too old. For the development
version, follow [Setup](repo:CONTRIBUTING.md) in a checkout, then activate
its environment with `source .venv/bin/activate` on Linux or macOS, or
`.venv\Scripts\Activate.ps1` in PowerShell.

Move to an empty directory with the environment still active. Keep all the
files there. Run each script from that directory. Only use models, rules,
profiles and templates you trust. They are code. See the
[security policy](repo:SECURITY.md).

```{toctree}
:numbered:
:maxdepth: 1

model
analyze
manual
assess
lints
report
template
properties
rules
rating
```

```{toctree}
:caption: Further reading
:maxdepth: 1

concepts
results
coding-agents
```
