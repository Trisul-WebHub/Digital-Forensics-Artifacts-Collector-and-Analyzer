# 🛡 Digital Forensics Artifacts Collector and Analyzer with AI

Collects evidence, analyses it and writes the report for **Windows, Linux, macOS, VMware ESXi and BSD**.
Use it only on systems you are authorised to examine.

![Demo report made from synthetic data: likely entry point, timeline summary and flagged indicators](docs/demo_report.png)

*Demo report made from synthetic data.*

## Two ways to analyse

| | Main tool (web GUI) | Universal engine |
|---|---|---|
| Start | `python3 forensics_master_FINAL.py`, then open http://localhost:5000 | **Universal** tab in the GUI, or `./start.sh` |
| Systems | Windows, Linux, macOS | Also ESXi and BSD |
| Needs on the target | Python | Nothing: shell script or PowerShell |
| Strength | Hayabusa, Chainsaw, YARA, AI review | Fast first answer: likely entry point, timeline, web/IIS attacks, ransomware, missing evidence |
| Internet | Downloads tools; a cloud AI provider, if chosen, receives findings | None (Volatility may download symbols) |

## Setup

```bash
git clone https://github.com/Trisul-WebHub/Digital-Forensics-Artifacts-Collector-and-Analyzer
cd Digital-Forensics-Artifacts-Collector-and-Analyzer
python3 -m venv .venv && . .venv/bin/activate
pip install -r requirements.txt
```

The universal engine is tested on Python 3.12.

## Universal engine

```bash
./start.sh                                          # menu: operating system, this or another device, path
python3 ufir.py run                                 # this computer
python3 ufir.py run --ssh root@HOST                 # remote Linux, macOS, BSD, ESXi
python3 ufir.py kit /media/usb/kit                  # USB kit, also for Windows
python3 ufir.py analyze EVIDENCE --case "Name"      # folder, .zip or .tar.gz
python3 ufir.py analyze EVIDENCE --memory           # with Volatility 3
```

- **Windows:** right-click `collect.bat` in the kit, Run as administrator, then analyse the .zip it makes.
- **ESXi:** `/tmp` is small, so add `--remote-dir /vmfs/volumes/DATASTORE`.
- **RAM capture:** put `avml` (Linux) or `winpmem.exe` (Windows, [WinPmem](https://github.com/Velocidex/WinPmem/releases)) in `collectors/tools/`. Windows kits then also get `collect_with_RAM.bat`. The drive must be exFAT or NTFS with more free space than the RAM: FAT32 cannot hold a file over 4 GB.
- **FTK Imager:** do not run its installer on the suspect machine. Install it on a clean Windows PC, then copy the installed folder to `collectors/tools/FTK_Imager/`; new Windows kits will include it.
- **Output:** `report.html`, `report.docx`, `timeline.csv`, `findings.csv`, `iocs.csv`, `evidence_hashes.csv`, `results.json`.
- **Your own rules:** edit `ufir/rules.py`.

Results are `Compromise indicated`, `Suspicious activity found`, `No clear sign`, `Inconclusive` (main logs missing) or `No result` (nothing readable).

## Indicators (IOCs)

Both engines list IOCs near the top of the report with the suspicious activity each one was tied to, its severity, first and last time and count. They are flagged from the evidence only. Nothing is sent to a reputation service, so check an indicator yourself before blocking it.

## Limits

- Detection is rule based. It can miss new techniques and flag normal administration, so an analyst must confirm every result.
- Not covered: phones, network devices and raw disk images (mount them read-only and analyse the folder).
- Evidence holds personal data. `.gitignore` keeps common evidence files out of Git, but check before every commit.
- If you choose a cloud AI provider, findings from the evidence are sent to that provider.

## Tests

```bash
python3 -W ignore -m unittest tests.test_ufir tests.test_web
```

## License

See [LICENSE](LICENSE).
