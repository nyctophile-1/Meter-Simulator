# Balanced fleets

A fleet spec lists cells (one NIC × one DLMS template each) and wave sizes. `fleet create` turns
it into one batch per cell per wave, so every wave is an even mix and a ramp is "start the next
wave". Batch names are `W<nn> <cell label>`; the wave number is read back from the name.

`agni-staging-1lakh.json` is the Agni staging fleet: 100,000 meters, 5 NICs × 3 categories,
14 waves (150, 850, 1k, 3k, 5k, then 9 × 10k).

## Run on the MAYA host

The command uses the same data folder as the service, so stop the service first. Run it as the
service user from the app folder, with the service's environment.

```bash
sudo systemctl stop maya-sim
cd /opt/maya-sim/app
sudo -u maya ./ManyMeterSimulator fleet plan /tmp/agni-staging-1lakh.json
sudo -u maya ./ManyMeterSimulator fleet create /tmp/agni-staging-1lakh.json --reset
sudo -u maya ./ManyMeterSimulator fleet export-registration /tmp/maya-registration
sudo -u maya ./ManyMeterSimulator fleet run-waves 1
sudo systemctl start maya-sim
```

- `create` refuses existing batches unless `--reset` is given. `--reset` also rewinds the index
  allocation to 1.
- `run-waves <n>` marks waves 1..n running and later waves stopped; batches without a wave name
  are left alone. The service loads running batches when it starts. `--skip <label prefix>`
  (repeatable) keeps matching cells stopped, e.g. `--skip TCP` while the host has no IPv6 path.
- RF cells push custom (non-DLMS) payloads, so each RF HES template needs
  `CustomPush:MeterCategories:<id>` and `CustomPull:MeterCategories:<id>` (1P, 3P or CT) plus the
  `EventIds` maps in the server's settings. The staging spec uses 93 (1P), 51 (3P) and 145 (CT):
  all three have the 12-byte push header and profile header 3 that the encoder needs.
- DLMS cells (TCP, 4G, IMG, KMesh) push the template's Instantaneous profile columns and its
  Block Load columns. The HES reads them by position (serial number N is element N + 1), so each
  cell's HES template must use the same column order:
  - `Template-31-D2.xml` (3P): 35-column instant, 12-column block with kWh/kVAh export at 10/11.
    It matches HES templates 31 and 88.
  - `MAYA_CT_D3.xml` (CT): 44-column instant and a 16-column block with kvarh Q1..Q4 at 10..13.
    It matches HES templates 89, 96 and 165.
- `export-registration` writes `nameplate.csv`, `metersecurity.csv` and `latestrouting.csv`
  (PostgreSQL CSV with a header, owner-only) with the same values as the in-app HES registration.
  Load them with `\copy kimbaldb_dbo.<table> (<header columns>) FROM '<file>' (FORMAT csv, HEADER true)`
  inside one transaction, then delete the files: they hold the simulator's demo meter keys.
- `MAYA_CT_D3.xml` must also be copied into the server's `Templates` folder; the staged deploy
  keeps server templates and does not overlay that folder.
