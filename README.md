# Go-BastetSecurity 🛡️ 🐾
**Open Source Windows Security Software**

Bastet Security Turbo は、Go言語とFyneフレームワークで構築された、軽量かつ高速なWindows向けオープンソース・アンチウイルスソリューションです。ClamAVの定義データベースを利用したスキャンと、リアルタイムのファイル監視機能を提供します。

---

## 主な機能 ✨

* 🚀 **超高速スキャン**: マルチコアCPUを最大限に活用した並列処理によるファイル検査。
* 👁️ **リアルタイム保護**: ダウンロードフォルダやデスクトップを常に監視し、脅威を即座に隔離。
* 📂 **スマート隔離システム**: 検知した脅威を安全な場所に退避（隔離）し、必要に応じて復元可能。
* 🔄 **自動定義更新**: ClamAVなどの最新ウイルス定義を自動的にバックグラウンドで同期。
* ⚙️ **リソース管理**: CPUやメモリの使用制限を設定可能で、PCの動作を妨げません。
* ✅ **ホワイトリスト管理**: `allowlist.txt` によるハッシュベースの除外設定に対応。

---

## 技術スタック 🛠️

* **Language**: Go (Golang)
* **GUI Framework**: [Fyne.io](https://fyne.io/)
* **Database**: ClamAV CVD (Integrated binary format)
* **Hashing**: SHA-256

---

## インストールと実行方法 🚀

### 1. 事前準備
* **OS**: Windows 10 / 11 (64-bit)
* **権限**: 管理者権限が必要です。

### 2. 実行手順
1.  [Releaseタブ](https://github.com/ERM073/Go-BastetSecurity/releases) から最新版の `BastetSecurity.exe` をダウンロードします。
2.  デスクトップなどの分かりやすい場所に配置します。
3.  `BastetSecurity.exe` をダブルクリックし、管理者権限で実行してください。

> [!IMPORTANT]
> **管理者権限の要求について**<br>
> 実行時やスキャン開始時に数回管理者権限が要求されます。これは本ソフトを「Windows Defender」の除外対象として自動登録し、セキュリティソフト同士の競合を防ぐためのものです。
> 許可を行わない場合、スキャン中にDefenderと干渉し、CPU使用率が100%になる可能性があるため、必ず許可してください。

---

## フォルダ構造 📂

アプリケーションは実行時に `C:\BastetSecurity` を自動作成し、以下の構造でデータを管理します。

* `DB/` : ウイルス定義データベース
* `Quarantine/` : 隔離された脅威ファイル（暗号化保存）
* `logs/` :
    * `allowlist.txt` : ユーザーが許可したファイルのハッシュリスト（手動編集可）
    * `quarantine_log.json` : 隔離履歴データ

---

## 免責事項 ⚠️

本ソフトウェアは教育および研究目的で作成されています。日常的なセキュリティ対策の補助として利用できますが、商用の総合セキュリティソフトを完全に代替するものではありません。本ソフトの使用によって生じた損害（データの損失、システムトラブル等）について、開発者は一切の責任を負いません。

---

## ライセンス 📄

[MIT License](LICENSE)

---

## スクリーンショット 📸
![Main Screen](https://github.com/ERM073/Go-BastetSecurity/blob/main/08-01-28_22h50_08.png?raw=true)
![Notify](https://github.com/ERM073/Go-BastetSecurity/blob/main/08-01-28_22h50_53.png?raw=true)
![Settings](https://github.com/ERM073/Go-BastetSecurity/blob/main/08-01-28_22h49_58.png?raw=true)
