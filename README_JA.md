# edge-rate-limiter (日本語ドキュメント)

Edge、Cloudflare Workers、Node.js 向けの、ゼロ依存・固定ウィンドウ型レートリミッター。外部依存ゼロで動作します。

## ストレージキーの互換性と移行

ソルト付きクライアントキーの導出を、バージョン付きドメインを使うHMAC-SHA-256に変更しました。既存バケットは異なるストレージキーを使うため読み込まれず、アップグレード後は対象クライアントのクォータが満額から始まります。このクォータリセットを考慮して切り替え、インスタンス間・デプロイ間で同じ秘密ソルトを維持してください。

---

## 特長

1. **外部依存ゼロ**: 追加パッケージ不要の完全自前実装。
2. **Zero-PII IP 匿名化**: IPアドレスを生で保持せず、ソルト付きHMACでキー化。
3. **IETF RateLimit 標準ヘッダー対応**: `RateLimit-Limit`, `RateLimit-Remaining`, `RateLimit-Reset`, `Retry-After` を自動出力。
4. **プラガブルなストア設計**: インメモリストアおよび分散KV/キャッシュ向けインターフェースを提供。

## クライアント識別とレート制限

`RateLimiter` は呼出側から渡されたキーを使い、HTTPヘッダーの送信元を認証しません。信頼できるネットワーク境界から得たアドレスを渡してください。ソルトは保存キーを匿名化しますが、未信頼ヘッダーを信頼可能にはしません。

### Cloudflare Workers

`cf-connecting-ip` を使う例は、リクエストがCloudflareの信頼済みエッジを通り、オリジンへ直接アクセスできない場合に限ります。

```typescript
import { RateLimiter } from 'edge-rate-limiter';

const limiter = new RateLimiter({ limit: 100, windowMs: 60_000 });

export default {
  async fetch(request: Request): Promise<Response> {
    const clientIp = request.headers.get('cf-connecting-ip');
    if (!clientIp) return new Response('Client address unavailable', { status: 400 });

    const result = await limiter.consume(clientIp);
    const headers = limiter.getHeaders(result);
    if (!result.success) return new Response('Too Many Requests', { status: 429, headers });
    return new Response('OK', { headers });
  },
};
```

### Node.js

外部公開するNode.jsサーバーでは、通信相手のアドレスを使います。リバースプロキシの背後では、信頼するプロキシをフレームワークに明示し、オリジンへの直接アクセスを防いだうえで、そのプロキシが設定したクライアントアドレスだけを使ってください。任意の `CF-Connecting-IP` や `X-Forwarded-For` ヘッダーを信頼しないでください。

```typescript
import { createServer } from 'node:http';
import { RateLimiter } from 'edge-rate-limiter';

const limiter = new RateLimiter({ limit: 100, windowMs: 60_000 });

createServer(async (request, response) => {
  const clientIp = request.socket.remoteAddress;
  if (!clientIp) {
    response.writeHead(400).end('Client address unavailable');
    return;
  }

  const result = await limiter.consume(clientIp);
  response.writeHead(result.success ? 200 : 429, limiter.getHeaders(result));
  response.end(result.success ? 'OK' : 'Too Many Requests');
}).listen(3000);
```

少なくとも32 UTF-8バイトの秘密ソルトを設定すると、保存キーに生のクライアント識別子を残さずに済みます。ソルトがない場合は識別子がそのまま保存されます。ソルトはサーバーまたはWorkerのシークレットストアから読み込んでください。

組み込みストアとロックが保証するのは1つのJavaScript isolate内の同時実行だけです。複数isolate・複数マシンで共通クォータを保証するには、Durable Objectなど単一所有者のストアを使ってください。Cloudflare KVやCache APIだけでは原子的な更新を保証しません。

---

## 関連エッジセキュリティパッケージ群

- [wasm-crypto-hash](https://github.com/takao-dev/wasm-crypto-hash): 超高速 WebAssembly & WebCrypto 暗号化スイート (SHA-2/3, BLAKE3, PQC, Argon2, TOTP, BIP-39)
- [edge-secure-token](https://github.com/takao-dev/edge-secure-token): タイミング攻撃耐性を持つ WebCrypto ベースの JWT & クレーム暗号化スイート
- [edge-session-crypto](https://github.com/takao-dev/edge-session-crypto): AES-GCM と鍵ローテーションを備えたステートレス暗号化クッキーセッション管理
- [zero-pii-redactor](https://github.com/takao-dev/zero-pii-redactor): ログ・AIプロンプト向けの超高速・ReDoSフリー PII マスキング＆匿名化ツール
- [webcrypto-secure-storage](https://github.com/takao-dev/webcrypto-secure-storage): AES-GCM & HMAC による改ざん検知機能付きセキュアKVストレージ
- [edge-audit-crypto](https://github.com/takao-dev/edge-audit-crypto): 暗号論的ハッシュチェーンによる改ざん耐性監査ログ記録
