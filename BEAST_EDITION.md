# Lucky Defense Lab — Beast Edition

A Windows desktop analysis engine plus Android companion for **offline inspection of user-provided or user-authorized Lucky Defense files**. The original installed game remains untouched.

## Current deliverable (foundation milestone)

### Desktop engine (Python 3.10+, standard library)
Run from the repository root:

```powershell
python desktop/lucky_lab.py scan path\to\base.apk -o reports\base-scan.json
python desktop/lucky_lab.py inventory path\to\split.apk -o reports\split-inventory.json
python desktop/lucky_lab.py extract path\to\assets-split.apk workspace\extracted
python desktop/lucky_lab.py folder workspace\extracted -o reports\assets.json
python desktop/lucky_lab.py compare reports\old-assets.json reports\new-assets.json -o reports\diff.json
```

The engine inventories ZIP/APK structures, classifies common Unity/Android assets, hashes files, extracts safely against path traversal, compares inventories, and flags limited static indicators. It is read-only except for explicit extraction/report output.

### Android companion
The Android app remains the phone-side APK selector, installed package scanner, split exporter and report viewer. It does not require root and does not alter the installed game.

## Feature map (33 requested modules)

| Module | Status / implementation boundary |
|---|---|
| APK discovery and split export | Android implemented |
| Deep recursive file scanning | Desktop folder inventory implemented |
| DEX decompilation | Planned; requires bundled/installed offline decompiler |
| IL2CPP analysis | Partial detection; metadata parser integration planned |
| String intelligence | Limited text/config inspection; full binary string index planned |
| Binary format identification | Basic extension/signature classification; expanded signatures planned |
| Unity asset browser | Inventory foundation; GUI viewer planned |
| Addressables explorer | Catalog discovery; parser planned |
| 3D model viewer | Planned; format-specific viewer dependency |
| Texture laboratory | File classification/inventory; preview/editor planned |
| Audio laboratory | File classification/inventory; playback/export UI planned |
| Animation explorer | Planned |
| Unit database | Searchable file evidence collection planned |
| Monster database | Searchable file evidence collection planned |
| Upgrade analyzer | Data extraction/parser planned |
| Summon probability researcher | Search only; distinguish local config from server-authoritative values |
| Combat mechanics explorer | Static reference research planned |
| Skill/ability explorer | Static reference research planned |
| Asset editor | Planned for supported formats and offline copies |
| Configuration editor | Planned with schema validation and backups |
| Hex editor | Planned |
| Patch creator | Planned |
| Mod profile manager | Planned |
| APK rebuilder | Planned; signing/reinstall constraints apply |
| Vulnerability detection | Limited static indicators; findings are not confirmed vulnerabilities |
| Network security analyzer | Static endpoint/config review only in current foundation |
| Integrity analyzer | Component discovery only; no protection bypass |
| Version difference engine | Inventory comparison implemented |
| Regression tester | Structural validation planned |
| Master investigation report | JSON reports implemented; unified UI planned |
| AI investigation assistant | Local indexed search first; no paid API required |
| Dependency graph | Planned from catalog/reference parsers |
| One-click recovery | Planned using immutable originals and patch rollback |

## Security and reliability principles
- Never patch the live installed game in place.
- Keep original APKs and assets immutable; work on copies.
- No root requirement.
- No credential exfiltration or secret disclosure in reports; redact before sharing.
- No anti-cheat bypass, online-match manipulation, purchase/currency manipulation, or server-side tampering.
- Security scan matches are leads, not proof. Runtime/server behavior cannot be inferred from static files alone.
- Some Unity assets, IL2CPP structures and gameplay values may be encrypted, stripped, compressed or server-authoritative.

## PC + Samsung design
The PC runs the resource-heavy analysis engine. The Android app remains the game device and companion controller. A secure local-network pairing/service is a separate integration milestone; this initial engine does not silently expose a network listener.
