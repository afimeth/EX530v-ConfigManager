# EX530v-ConfigManager

**Status: proof of concept.** Offline tool for inspecting and patching configuration
backups of a TP-Link EX530v(EU) router. It never connects to, authenticates against,
uploads to or flashes a router.

## What it demonstrates

- Parsing the vendor's XML-like `DslCpeConfig` format, which has unquoted `val=` attributes
  and `instance=` indices, into dotted paths such as
  `DslCpeConfig.Device.WiFi.Radio[1].Channel`.
- A summary of the config: its SHA-256, its size and how many valued fields each section has.
- Policy-driven patching that refuses unsafe edits:
  - every change must state the value it expects to find (`expect`), and the path must
    match exactly one field;
  - paths that look like secrets (Password, Key, Token, ...) and protected subtrees
    (management server, remote access, device info, PPP, Ethernet, routing, ...) are refused;
  - values that would need vendor escaping are refused;
  - the output is a new file with mode 0600 and never overwrites the input.

## Run it

Needs Python 3.8 or newer and nothing outside the standard library.

```sh
# summary of a config
python3 ex530v_config.py examples/sample-config.xml inventory

# build a patched candidate from a policy
python3 ex530v_config.py examples/sample-config.xml candidate \
    --policy examples/policy.demo.json --out out/candidate.xml

# a policy that touches a secret field is refused
python3 ex530v_config.py examples/sample-config.xml candidate \
    --policy examples/policy.denied.json --out out/x.xml
```

`examples/sample-config.xml` is a small made-up config with placeholder values.
`policy.example.json` is an empty policy to start your own from:

```json
{"model":"EX530v(EU)","changes":[{"path":"DslCpeConfig.Device....","expect":"old","value":"new"}]}
```

To use it on a real router, export and decrypt the backup yourself, run `candidate`
on it, and review the diff. Nobody has checked that the router accepts a patched
file back. `.gitignore` ignores real configs and policies (`*.json`, `*.cfg`, `*.conf`)
so they don't get committed by accident.
