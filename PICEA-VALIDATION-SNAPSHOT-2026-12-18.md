# PICEA EM-30 live validation snapshot
2026-12-18 00:03-00:06 CET, read-only, night. Private addresses/site ID/tariffs redacted.
Live changing: battery SoC 100% 53.9V ~14-15W, grid ~6-14W fluctuating, H2 HP 110.3 bar 36.4%, MP 28.5 bar, electrolyser standby 0W 17.8C, ventilation level2 13.3C, cooling HX 13.0-13.2C.
Known defects: house load/hot water/heating rendered 0 missing, battery charge/discharge label contradiction, fuel cell Ready vs Offline, MP SoC 101.5% scaling, archive stale since 2026-08-18, charts empty, no per-DP timestamps/quality.
Demo pages labelled demo, numbers NOT measurements.
Level: proof-of-connectivity Level2/5, validates reading EM-30 subset, not energy balance/efficiency/control.
Next trust step: timestamped CSV days, missing flags, sign/SoC fix, reference meter, hash-chained dataset.
