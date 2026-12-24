# internal-jwt-handling

Service Gateway が発行する内部 JWT を扱う Go のライブラリ  
発行する側の Service Gateway と、検証する側の各サービスが使う  
内部 JWT の仕様は [docs/internal_jwt.md](docs/internal_jwt.md) にある

## パッケージ

| パッケージ | 内容 |
| --- | --- |
| `internaljwt`（ルート） | クレームと JWK の定義。ほかのパッケージが共有する |
| `issuer` | 内部 JWT の発行と、署名鍵の読み込み |
| `verifier` | 内部 JWT の検証 |
| `jwks` | Service Gateway の JWKS の取得とキャッシュ |
| `interceptor` | connect の RPC の認証と認可。[protoc-gen-authz-go](https://github.com/pj-hoakari/protoc-gen-authz-go) が生成するポリシーの表を使う |
| `jwtgen` | 開発とテストに使う内部 JWT と JWKS の生成 |

使い方は `go doc` で確かめられる

```bash
go doc github.com/pj-hoakari/internal-jwt-handling/interceptor
```

## 開発用のトークンを作る

`cmd/jwtgen` は、内部 JWT とその検証に使う JWKS を JSON で標準出力に書く

```bash
go run ./cmd/jwtgen \
  -audience tolo-observation \
  -token-use event_access \
  -tenant-public-id 0123456789abcdef \
  -event-public-id fedcba9876543210 \
  -subject user-owner \
  -scope "events.read"
```

フラグの一覧は `go run ./cmd/jwtgen -h` で表示する

各サービスの開発用サーバー（`cmd/mockdeps`）には、`jwtgen.NewServeMux` を組み込む  
返る `http.ServeMux` は `GET /.well-known/jwks.json` で JWKS を配信し、`POST /token` でその JWKS で検証できるトークンを発行する。リクエストで省いた項目には、引数の `Config` の値を使う  
依存先のモックは、同じ `ServeMux` に足す

## 開発

```bash
mise trust
mise install
go test ./...
golangci-lint run
```

`docs/` の文書は hoakari-root から配られる写しなので、このリポジトリでは直さない
