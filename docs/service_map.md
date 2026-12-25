# サービス間の関係と主要なやり取り（図）

位置づけ: サービス（デプロイ単位）視点の図。ドメイン（コンテキスト）視点は domain/context_map.md で扱う
内容の根拠: spec-base/README.md（通信規約・索引）と service/ 各仕様。図と本文が食い違う場合は各仕様を正とする

図のService Gatewayは論理的な1サービスを表す。Composeは公開用と内部用の2listenerを持つ1配備、Cloud Runは公開用と内部用の2配備とする。
外部クライアントとサービスAはいずれもGatewayの受信側RPCを呼び、Gatewayの生成クライアントが後段を呼ぶ。protoは同一契約を再利用し、必要な箇所だけを独自に定義する。
Cloud Runの公開用GatewayはInvoker IAMを無効化してRPCごとに外部資格情報を認証・認可し、内部用Gatewayと後段はingressとInvoker IAMで到達を制限する。JWKSは匿名公開する。
到達制御は service_transport.md に従う。

前提（凡例に共通）

- Auth、Edge Bridge Service、および Observation → Flow／Line（直接呼び出し）以外の同期 RPC はすべて Service Gateway を経由する。図では見やすさのため、サービス間の GW を省略する
- Edge Bridge Service は WebRTC のシグナリングのみを担い、Service Gateway の後ろに置かない。映像はページ間で直接やりとりする
- PubSub は情報更新 push の3トピックだけに使う。at-least-once 配信、イベント単位の順序キー、受信側の冪等処理を前提とする
- 実線＝同期RPC（Connect。直接例外のプロトコルは各仕様に従う）または限定HTTP例外、太線（==>）＝PubSub、点線＝リスナー・参照系・外部プッシュ
- BFF は図では省略する（管理 UI と観測ページの Auth・GW・Edge Bridge Service への接続は BFF 経由。外部トークンは BFF のサーバ側に保持し、ブラウザへ渡さない）
  スタッフアプリはログインも Token Exchange も直接 Auth と行う（public client の直接交換。トークンは DPoP で鍵束縛）。API 呼び出しはアプリ→GW のまま
  観測ページの Heartbeat と計測報告は BFF を通るため、BFF は現場運用の経路上にある（ADR-0088）
  ESP カメラは BFF を挟まず、Auth の Device Authorization と Edge Bridge Service を直接呼ぶ（ADR-0127）

## 1. サービス間の関係全体図

```mermaid
flowchart LR
  subgraph CL["クライアント"]
    StaffApp["スタッフアプリ"]
    AdminUI["管理 UI（オーナー／スタッフ）"]
    EdgeDev["観測ページ端末（推論デバイス）"]
    ESPCam["ESP カメラ"]
    GuestBr["ゲスト（ブラウザ／サイネージ）"]
  end

  Auth["Auth（IdP）<br/>OIDC 標準 HTTP"]
  EB["Edge Bridge Service<br/>WebRTC シグナリング（GW を経由しない）"]
  GW["Service Gateway<br/>（明示例外以外の同期RPC）"]

  subgraph SV["マイクロサービス（gRPC / Connect）"]
    direction TB
    TM["Tenant Management<br/>（関係参照 Relation を実装）"]
    GA["Graph Authoring"]
    OBS["Observation"]
    FLOW["Flow Control<br/>（ステートレス）"]
    LINE["Line Control<br/>（ステートレス）"]
    OP["Operation"]
    RT["Realtime"]
    NT["Notification"]
    RA["Reference Aggregation<br/>（保護境界外）"]
    GS["Guest Service"]
  end

  subgraph MSG["メッセージング・変更通知（GW 非経由）"]
    PS["PubSub<br/>guest-status / guest-messages / realtime-delivery"]
    FS["Firestore<br/>最終更新ID（イベント単位）"]
  end

  subgraph EXT["外部"]
    FCM["FCM"]
    WX["天気 API"]
  end

  %% 認証（OIDC。GW を経由しない唯一の HTTP）
  StaffApp -. "ログイン・Token Exchange（認可コード＋PKCE、DPoP）" .-> Auth
  AdminUI -. "アカウント登録／ログイン／registration トークン" .-> Auth
  EdgeDev -. "ログイン・Token Exchange・自動更新（認可コード＋PKCE、DPoP）" .-> Auth
  ESPCam -. "Device Authorization（events.stream）" .-> Auth

  %% クライアント → GW → 各サービス
  StaffApp -- "全 RPC（Operation・Observation・Realtime.Fetch・Notification.トークン管理・Graph.GetPublishedGraph 等）" --> GW
  AdminUI -- "匿名の仮テナント作成・所有権取得・Tenant管理・Graph編集・エッジ登録・観測設定値" --> GW
  EdgeDev -- "計測値送信・Heartbeat・観測点の追加（event_access）" --> GW
  EdgeDev -. "シグナリング" .- EB
  AdminUI -. "シグナリング" .- EB
  ESPCam -. "シグナリング" .- EB
  EdgeDev -. "映像（P2P。サービスを介さない）" .- AdminUI
  EdgeDev -. "カメラ映像（P2P。サービスを介さない）" .- ESPCam
  GuestBr -- "ゲスト用ページ（HTTP・未認証）" --> GW
  GW --> SV

  %% サービス間（同期 RPC。GW は省略表記）
  OBS -- "グラフ版・紐づけ・ゲート指定・QR 設置箇所" --> GA
  OBS -- "Optimize（GW 非経由の直接呼び出し）" --> FLOW
  OBS -- "GuideQueues（GW 非経由の直接呼び出し）" --> LINE
  OBS -- "配信依頼・フィードバック引き渡し" --> OP
  OBS -- "参照値取得" --> RA
  OP -- "SendPush（閉デバイス）" --> NT
  OP -- "匿名化済みフィードバック投入（内部バッチ）" --> RA
  GS -- "QR 計上・復旧 pull" --> OBS
  GS -- "復旧 pull（メッセージ）" --> OP
  GS -- "表示名・QR 設置箇所" --> GA
  GA -- "参照整合（GetEvent）" --> TM
  GS -- "イベント名（GetEvent）" --> TM
  Auth -. "所属・ロール参照（内部 I/F。仕様対象外）" .- TM

  %% PubSub（情報更新 push）
  OBS == "publish: guest-status" ==> PS
  OP == "publish: guest-messages / realtime-delivery" ==> PS
  PS == "購読: guest-status / guest-messages" ==> GS
  PS == "購読: realtime-delivery" ==> RT

  %% 変更通知と外部
  RT -- "最終更新IDを更新" --> FS
  FS -. "リアルタイムリスナー（変更検知）" .-> StaffApp
  NT -- "プッシュ送信" --> FCM
  FCM -. "プッシュ通知" .-> StaffApp
  GS -- "周期取得" --> WX
```

補足

- IdP 発行トークンは Service Gateway が検証し、内部 JWT へ変換して各サービスへ転送する。JWKS と introspection の endpoint は OIDC Discovery と Authorization Server Metadata から解決する（service_gateway_spec.md）
  各サービスは Service Gateway の JWKS で内部 JWT をローカル検証する（図では省略）
- introspection は管理系書き込み6 RPCの active／revoked 確認に限定し、同じ6 RPCの現在権限は Tenant Management が同一 DB で確認する
- Flow／Line の呼び出し元は観測のみで、この呼び出しは Service Gateway を経由しない（各仕様参照）。Flow／Line の型も観測の外へ出さず、Operation・Reference Aggregation とは各サービスの型で受け渡す（観測が変換する）。Realtime・Notification は Operation の支援機構である（独立コンテキストではない）
- Firestore の読み取り（Realtime の変更検知、WebRTC シグナリング）は Firebase Auth カスタムトークンによるアクセス制御を伴う（Realtime、Edge Bridge Service）
- 関係参照（RelationAdminService）はTenant Managementが実装する。ClaimTenantOwnershipのオーナー所属作成とAcceptTenantInvitationの所属作成はサービス内部で完結し、サービス間RPCを経ない
- ゲート開閉（OperateGate）・観測点設定変更（UpdateObservationPointConfig）はスタッフアプリから Observation を直接呼び出す。Operation→Observation の同期 RPC はない
- Reference Aggregation はどのテナント保護境界にも属さず、入出力にテナント識別子を持たない

## 2. やり取りの図（シーケンス）

### 2.1 主系統: 計測 → 最適化 → スタッフ配信・ゲスト状況更新

計測値の受信から、スタッフへの提案配信（開＝Realtime／閉＝Notification）とゲスト向け状況の更新までの一連の流れ
グラフ・紐づけ・ゲート指定の取得は毎回ではなく版の更新に応じて行う（図では1回で代表）

```mermaid
sequenceDiagram
  autonumber
  participant Edge as エッジ端末
  participant Obs as Observation
  participant GA as Graph Authoring
  participant Flow as Flow Control
  participant Line as Line Control
  participant Op as Operation
  participant PS as PubSub
  participant RT as Realtime
  participant FS as Firestore
  participant NT as Notification
  participant App as スタッフアプリ
  participant GS as Guest Service

  Edge->>Obs: 計測値送信（event_access）
  Obs->>Obs: 正規化（人/分）・観測スナップショット確定
  Obs->>GA: 現在のグラフ版・紐づけ・ゲート指定・QR 設置箇所を取得
  Obs->>Flow: Optimize（Flow の型へ変換したグラフ・スコア＋履歴の要約＋検知状態＋手動介入＋参照値＋設定値）
  Flow-->>Obs: 提案＋更新後の検知状態（観測が解釈せず永続化）
  Obs->>Line: GuideQueues（グラフ＋局所スコア＋ゲート状態＋前回行列状態＋履歴）
  Line-->>Obs: 更新後行列状態＋検知＋案内＋guest_digest＋形状提案
  Obs->>Obs: 結果を永続化（PostgreSQL の時系列テーブル）
  Obs->>Op: RequestProposalDelivery（提案・案内。宛先はスタッフのみ）
  Op->>Op: 接続状態で配送を振り分け（DeliveryRouted）
  Op->>PS: realtime-delivery へ publish（DeliveryOrder。delivery_id 採番）
  PS->>RT: 配信（at-least-once）
  RT->>RT: 配信ログへ永続化（delivery_id で重複排除）
  RT->>FS: 最終更新IDを更新
  FS-->>App: リスナーが変更を検知（フォールバックはロングポーリング）
  App->>RT: FetchDeliveries（resume_after_delivery_id）
  RT-->>App: Envelope 一式（提案・案内・メッセージ）
  Op->>NT: SendPush（閉デバイス宛。到着を伝えるのみ）
  NT->>App: FCM プッシュ通知（開いて Fetch・参照系で本文取得）
  Obs->>PS: guest-status へ publish（ID と数値のみ。sequence 付与）
  PS->>GS: 配信 → 読み取りモデル更新（sequence の新旧判定で冪等）
```

### 2.2 ゲスト向けメッセージとゲストアクセス

スタッフの手動配信がゲストに届くまでと、ゲストのアクセス時の応答（自 DB だけで完結する）

```mermaid
sequenceDiagram
  autonumber
  participant App as スタッフアプリ
  participant Op as Operation
  participant PS as PubSub
  participant GS as Guest Service
  participant GA as Graph Authoring
  participant Wx as 天気 API
  participant Guest as ゲスト
  participant Obs as Observation

  Note over GS: 事前準備（起動時・周期）
  GS->>GA: GetDisplayNames／GetQrLocations／GetGuideMapLayout（表示名＋端点、QR 設置箇所、案内マップレイアウト）
  GS->>Wx: 天候を周期取得（所在地は自サービスの設定）

  App->>Op: SendStaffMessage（audience=GUEST）
  Op->>PS: guest-messages へ publish（GuestMessagesUpdate）
  PS->>GS: 配信 → 自 DB に保持（message_id で冪等。GuestMessageUpdated）

  Guest->>GS: QR（設置箇所×種類の発行 URL）からアクセス
  GS-->>Guest: ページ構成（コンポーネントの組み合わせ）
  loop ページを構成する各コンポーネント
    Guest->>GS: コンポーネント API（混雑／行列／天候／メッセージ）
    GS-->>Guest: 読み取りモデルから応答（表示名を付与。外部問い合わせなし）
  end
  GS->>Obs: ReportMeasurements（source=QR。ページ表示時に設置箇所単位で1回・バッチ）

  Note over GS,Op: 復旧突き合わせ（起動時・低頻度定期）: GetGuestSnapshot／ListStaffMessages を pull
```

### 2.3 匿名の仮テナント作成と所有権取得

```mermaid
sequenceDiagram
  autonumber
  participant User as 未認証ユーザー
  participant GW as Service Gateway
  participant TM as Tenant Management
  participant IdP as Auth（IdP）

  User->>GW: StartTenantRegistration（未認証）
  GW->>GW: レート制限・ボット対策
  GW->>TM: 認証メタデータなしで転送
  TM->>TM: pending_ownerの仮テナント作成<br/>取得トークンのハッシュを保存
  TM-->>User: tenant_id・所有権取得トークン・expires_at
  User->>IdP: 仮テナントと所有権取得トークンを指定したAuthorization Code Flow（scope=tenant.join）
  IdP->>TM: 所有権取得トークンの有効性を照会（消費しない）
  User->>IdP: POST /api/signup（仮テナントにアカウント作成）
  IdP-->>User: registration Access Token（scope=tenant.join）
  User->>GW: ClaimTenantOwnership<br/>registration Token＋所有権取得トークン＋サブドメイン名
  GW->>TM: 主体を維持した内部JWTへ変換して転送
  TM->>TM: トークン検証・オーナー所属・owned遷移・サブドメイン名の確定・取得トークン消費
  TM-->>User: ownedのTenant
  User->>IdP: tenantId指定で再認可
  IdP-->>User: tenant_access
```


### 2.4 招待によるスタッフの参加

```mermaid
sequenceDiagram
  autonumber
  participant Owner as オーナー（管理 UI）
  participant User as 招待された人（Web）
  participant GW as Service Gateway
  participant TM as Tenant Management
  participant IdP as Auth（IdP）

  Owner->>GW: CreateTenantInvitation（tenant_access + tenant.write）
  GW->>TM: 内部JWTへ変換して転送
  TM->>TM: 現在権限の確認・招待の作成<br/>招待トークンのハッシュを保存
  TM-->>Owner: 招待・招待トークン
  Owner-->>User: 招待 URL を渡す
  User->>User: 招待トークンを BFF のセッションへ移す
  User->>IdP: 招待先のテナントと招待トークンを指定したAuthorization Code Flow（scope=tenant.join）
  IdP->>TM: 招待トークンの有効性を照会（消費しない）
  User->>IdP: POST /api/signup または POST /api/login（招待先のテナントのアカウント）
  IdP-->>User: registration Access Token（scope=tenant.join）
  User->>GW: AcceptTenantInvitation<br/>registration Token＋招待トークン
  GW->>TM: 主体を維持した内部JWTへ変換して転送
  TM->>TM: 招待の検証・所属の作成・招待トークンの消費
  TM-->>User: Membership
  User->>IdP: tenantId指定で再認可
  IdP-->>User: tenant_access
```

### 2.5 ESP カメラの登録・認可・接続

```mermaid
sequenceDiagram
  autonumber
  participant Staff as 設置者（管理 UI）
  participant BFF as BFF
  participant Obs as Observation
  participant IdP as Auth（IdP）
  participant ESP as ESP カメラ
  participant EB as Edge Bridge Service
  participant Page as 観測ページ（推論デバイス）

  Staff->>BFF: ESP カメラを登録（イベント、表示名、紐づけ先の観測ページ）
  BFF->>Obs: RegisterEdgeDevice（kind=CAMERA）
  Obs-->>BFF: edge_device_id、登録状態
  Staff->>ESP: Web Serial で状態を問い合わせ
  ESP-->>Staff: 状態（映像方式を含む）
  Staff->>BFF: 映像方式を申告
  BFF->>Obs: ReportCameraTransport（映像方式。紐づけの制約に反すれば拒否）
  Staff->>ESP: Web Serial で Wi-Fi、signaling、Firebase、edge_device_id を書込
  ESP->>IdP: Device Authorization（client_id、scope=events.stream）
  IdP-->>ESP: device_code、user_code
  ESP-->>Staff: user_code をシリアル出力
  Staff->>BFF: user_code と選択カメラを承認
  BFF->>Obs: 端末の所属・種別・登録状態を確認
  BFF->>IdP: device-authorization/approve（user_code、event_id、edge_device_id）
  IdP-->>ESP: event_access、Refresh Token（polling）
  Page->>BFF: 観測ページのセッション（接続用 client のトークンを保持）
  BFF->>EB: RequestConnection（委任されたカメラ）
  EB-->>BFF: session_id
  BFF->>EB: IssueFirestoreToken（edge_device_id、session_id）
  EB-->>BFF: console 用 Firestore トークン（session 束縛）
  ESP->>EB: IssueFirestoreToken（events.stream）
  EB-->>ESP: edge 用 Firestore トークン（edge_device_id 束縛）
  Page->>ESP: SDP/ICE を Firestore で交換し、映像を P2P で受信
```

カメラ端末の登録解除とイベント終了では、BFF が先に IdP の `device-authorization/revoke` を成功させ、その後に Observation の登録解除またはイベント状態の変更を確定する。IdP に失効を記録できなければ、カメラの解除とイベント終了は完了しない。観測ページ端末の登録解除は既存の手順のままとする。
