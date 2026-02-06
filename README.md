# minidns — ミニマル権威DNSサーバー

DNS プロトコルの仕組みを学ぶために C 言語で実装した、最小構成の権威 DNS サーバー。
外部ライブラリを使わず POSIX 標準のみで動作する。

## 機能

- A / AAAA / CNAME レコードの応答
- DNS ラベル圧縮ポインタの解析
- 大文字小文字を区別しない名前マッチング (RFC 1035)
- 適切な RCODE 応答 (NOERROR / NXDOMAIN / FORMERR / NOTIMP)
- クエリログ出力

## ファイル構成

```
minidns/
├── Makefile    ビルド設定
├── dns.c       全実装を含む単一ソースファイル
├── test.sh     自動テストスクリプト
└── README.md
```

## ビルドと起動

```bash
make
./minidns 5053
```

ポート 53 は root 権限が必要なため、開発時は 1024 以上のポートを使う。

## テスト

`dig` コマンドが必要。

```bash
./test.sh          # デフォルトポート 5153
./test.sh 5053     # ポート指定
```

手動で試す場合:

```bash
# A レコード
dig @127.0.0.1 -p 5053 example.com A

# AAAA レコード
dig @127.0.0.1 -p 5053 example.com AAAA

# CNAME レコード
dig @127.0.0.1 -p 5053 www.example.com CNAME

# 存在しないドメイン → NXDOMAIN
dig @127.0.0.1 -p 5053 nonexistent.com A

# 名前はあるが型がない → NOERROR, ANSWER: 0
dig @127.0.0.1 -p 5053 mail.example.com AAAA
```

## ハードコードされたゾーンデータ

| 名前 | タイプ | TTL | RDATA |
|------|--------|-----|-------|
| `example.com` | A | 3600 | `93.184.216.34` |
| `example.com` | AAAA | 3600 | `2606:2800:220:1:248:1893:25c8:1946` |
| `www.example.com` | CNAME | 3600 | `example.com` |
| `mail.example.com` | A | 3600 | `93.184.216.35` |
| `blog.example.com` | CNAME | 3600 | `example.com` |

## 処理フロー

```
recvfrom()
  → handle_query()
      ├─ ヘッダー検証 (QR=0, OPCODE=0, 長さ>=12)
      ├─ parse_question() → dns_name_to_text()
      ├─ log_query()
      └─ build_response()
           ├─ ヘッダーコピー & フラグ設定 (QR=1, AA=1)
           ├─ 質問セクションをそのままコピー
           ├─ zone_lookup() でレコード検索
           ├─ write_rr() で回答セクション追加
           └─ RCODE 設定
  → sendto()
```

## 学習ポイント

- **バイトオーダー**: DNS のマルチバイト整数はビッグエンディアン。`htons()` / `ntohs()` / `htonl()` / `ntohl()` で変換する
- **ラベルエンコード**: `\x07example\x03com\x00` のように「長さ + 文字列」の繰り返しで名前を表現する
- **ラベル圧縮**: 先頭 2 ビットが `11` のバイトは圧縮ポインタ。残り 14 ビットがメッセージ内オフセットを指す
- **UDP 最大サイズ**: RFC 1035 では DNS メッセージは 512 バイトまで

## 参考

- [RFC 1035 — Domain Names - Implementation and Specification](https://datatracker.ietf.org/doc/html/rfc1035)
