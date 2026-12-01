# Active Context — Passive Scan (PS)

## 完了 (Step 4)
ルール辞書 20/20 + `vendor_email_wrapper.yaml`（ja/en/zh-HK、T0 用 `t0_item_template`）· `app/rendering/{loader,renderer}.py`
（SandboxedEnvironment、required_context_vars 欠落→`N/A`、T0 は technical_spec/verification_step 非表示、role 別メール）·
`schemas/scan.py` に `Locale`/`RenderedItem`/`RenderedEmail`/`RenderedReport` と `ScanResult.locale|rendered`、`scan_result.schema.json` も同期 ·
`worker.scan_job(..., locale)` が `rendered` を生成 · `GET /scans/{job_id}?locale=` は再レンダリングのみ（保存結果は不変）· pytest 111 passed。
## 次（順）
1) `app/checks/` 20 プラグイン → 2) スコア golden fixture → 3) T0 フロント → 4) デプロイ。
決定: WARN かつ辞書が fail の項目は描画しない（`business_impact` が発火状態を決める）。
