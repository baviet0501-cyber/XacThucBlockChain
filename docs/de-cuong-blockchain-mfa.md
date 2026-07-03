# Đề cương đồ án: Ứng dụng xác thực đa nhân tố sử dụng blockchain

## 1. MỞ ĐẦU

### 1.1. Tính cấp thiết của đề tài

Trong các hệ thống thông tin hiện nay, xác thực người dùng là lớp bảo vệ đầu tiên trước các rủi ro như lộ mật khẩu, dò quét mật khẩu, phishing, chiếm đoạt phiên đăng nhập và truy cập trái phép vào dữ liệu cá nhân. Cơ chế đăng nhập chỉ dựa trên mật khẩu không còn đủ an toàn vì người dùng có thể đặt mật khẩu yếu, tái sử dụng mật khẩu hoặc bị đánh cắp thông tin đăng nhập qua các kênh tấn công xã hội.

Xác thực đa nhân tố (Multi-Factor Authentication - MFA) giúp giảm rủi ro bằng cách yêu cầu người dùng chứng minh nhiều yếu tố khác nhau, ví dụ mật khẩu kết hợp với mã TOTP trên thiết bị cá nhân. Tuy nhiên, các hệ thống MFA truyền thống vẫn còn một số hạn chế. Nhật ký xác thực thường nằm tập trung trong cơ sở dữ liệu của hệ thống, nên việc kiểm chứng sau sự cố phụ thuộc nhiều vào độ tin cậy của máy chủ. Một số cơ chế xác thực cũng yêu cầu máy chủ lưu hoặc xử lý dữ liệu nhạy cảm, làm tăng rủi ro nếu hệ thống bị xâm nhập.

Blockchain cung cấp khả năng ghi nhận bằng chứng theo hướng khó sửa đổi và có thể kiểm chứng độc lập. Trong bài toán xác thực, blockchain có thể được dùng để neo hash của sự kiện xác thực hoặc trạng thái đăng ký yếu tố xác thực, qua đó hỗ trợ kiểm toán mà không cần công khai dữ liệu người dùng. Bên cạnh đó, Zero-Knowledge Proof (ZKP) cho phép chứng minh một thông tin là hợp lệ mà không tiết lộ trực tiếp bí mật. Đây là hướng tiếp cận phù hợp với các hệ thống xác thực cần cân bằng giữa bảo mật, quyền riêng tư và khả năng kiểm chứng.

Từ các lý do trên, đề tài "Ứng dụng xác thực đa nhân tố sử dụng blockchain" được lựa chọn nhằm xây dựng một nguyên mẫu hệ thống MFA kết hợp frontend web, backend API, cơ sở dữ liệu, smart contract và cơ chế ZKP. Project hiện tại sử dụng TypeScript workspace gồm Express/Prisma API, React/Vite frontend, Hardhat/Solidity contracts và công cụ ZKP với circom/snarkjs. Hệ thống có chế độ blockchain mô phỏng cho phát triển và chế độ strict để yêu cầu cấu hình on-chain đầy đủ khi hướng tới staging/production.

### 1.2. Mục tiêu thực hiện đồ án

Đồ án hướng đến các kết quả cụ thể sau:

- Xây dựng được ứng dụng web xác thực đa nhân tố gồm giao diện người dùng, backend API và cơ sở dữ liệu quản lý người dùng, phiên đăng nhập, yếu tố MFA và nhật ký xác thực.
- Cài đặt được các luồng xác thực chính: đăng ký tài khoản, đăng nhập bằng mật khẩu, xác thực TOTP, quản lý factor, refresh token qua cookie HttpOnly và đăng xuất.
- Xây dựng được smart contract phục vụ ghi nhận hoặc kiểm chứng hash của sự kiện xác thực, commitment ZKPass và Merkle root của zkAuth trên môi trường blockchain thử nghiệm.
- Tích hợp được cơ chế ZKP ở mức nguyên mẫu có phân tách rõ giữa chế độ stub phục vụ phát triển và chế độ real proof phục vụ hướng triển khai production.
- Thiết kế được cơ chế audit trail gồm tạo sự kiện xác thực, neo sự kiện lên blockchain, lưu trạng thái anchor và retry các anchor thất bại bằng audit reconcile worker.
- Thực hiện được đánh giá bảo mật mã nguồn: phân quyền, chống IDOR, xác thực MFA challenge, bảo vệ token, validation đầu vào, CORS, rate limiting, quản lý secret và rủi ro dependency.
- Xây dựng được bộ kiểm thử tự động cho API, luồng xác thực, audit, ZKP và smart contract để hỗ trợ kiểm tra hồi quy khi mở rộng hệ thống.
- Hoàn thiện được tài liệu phân tích, thiết kế, triển khai và đánh giá hệ thống để phục vụ báo cáo đồ án.

## 2. DỰ KIẾN CÁC CHƯƠNG, MỤC

### Chương 1. Cơ sở lý thuyết về xác thực đa nhân tố, blockchain và Zero-Knowledge Proof

Chương này trình bày các khái niệm nền tảng làm cơ sở cho đề tài, gồm xác thực người dùng, MFA, TOTP, blockchain, smart contract, audit trail và ZKP.

1.1. Tổng quan về xác thực người dùng
1.2. Xác thực đa nhân tố và các dạng yếu tố xác thực
1.3. Thuật toán TOTP và cơ chế mã một lần theo thời gian
1.4. Blockchain, smart contract và khả năng kiểm chứng dữ liệu
1.5. Zero-Knowledge Proof và ứng dụng trong xác thực bảo vệ quyền riêng tư
1.6. Các rủi ro bảo mật thường gặp trong hệ thống xác thực web
Kết luận Chương 1

### Chương 2. Phân tích yêu cầu và thiết kế kiến trúc hệ thống

Chương này phân tích bài toán, xác định phạm vi hệ thống, yêu cầu chức năng, yêu cầu bảo mật và thiết kế kiến trúc tổng thể của ứng dụng Blockchain MFA.

2.1. Phát biểu bài toán và phạm vi đề tài
2.1.1. Bối cảnh và vấn đề cần giải quyết
2.1.2. Phạm vi chức năng của nguyên mẫu
2.1.3. Giới hạn chưa xử lý trong phạm vi đề tài

2.2. Đối tượng sử dụng và các luồng nghiệp vụ chính
2.2.1. Người dùng thông thường
2.2.2. Quản trị viên hệ thống
2.2.3. Luồng đăng ký, đăng nhập và xác thực MFA
2.2.4. Luồng xem nhật ký xác thực và trạng thái blockchain

2.3. Yêu cầu chức năng
2.3.1. Đăng ký tài khoản và khởi tạo yếu tố xác thực
2.3.2. Đăng nhập bằng mật khẩu và xác minh MFA
2.3.3. Quản lý factor TOTP, ZKPass và zkAuth
2.3.4. Ghi nhận audit trail và tra cứu sự kiện xác thực
2.3.5. Theo dõi blockchain status và contract state

2.4. Yêu cầu phi chức năng
2.4.1. Yêu cầu bảo mật và quyền riêng tư
2.4.2. Yêu cầu kiểm thử và khả năng bảo trì
2.4.3. Yêu cầu mở rộng backend, frontend và blockchain module
2.4.4. Yêu cầu chạy ở simulated mode và strict mode

2.5. Kiến trúc tổng thể
2.5.1. Frontend React/Vite
2.5.2. Backend Express API
2.5.3. PostgreSQL/Prisma và Redis hoặc memory store
2.5.4. Smart contract và blockchain client
2.5.5. ZKP tooling với circom/snarkjs

2.6. Thiết kế dữ liệu
2.6.1. User, Credential và Session
2.6.2. Factor và vòng đời factor
2.6.3. MfaChallenge và kiểm soát phiên xác thực
2.6.4. AuthEvent, AuditAnchor và ContractState
2.6.5. MerkleTreeCache cho zkAuth

2.7. Thiết kế xác thực và bảo vệ phiên đăng nhập
2.7.1. JWT access token
2.7.2. Refresh token qua cookie HttpOnly
2.7.3. Logout, revoke session và denylist
2.7.4. Kiểm tra challenge TTL, số lần thử và context IP/User-Agent

2.8. Thiết kế bảo mật API
2.8.1. Validation đầu vào bằng Zod
2.8.2. Rate limiting và body size limit
2.8.3. CORS allowlist và Helmet
2.8.4. Mã hóa TOTP secret và quản lý secret qua biến môi trường
2.8.5. Phân quyền admin/member và chống IDOR

2.9. Thiết kế blockchain và audit
2.9.1. Cấu trúc event hash và commitment
2.9.2. Trạng thái anchor: queued, anchored, simulated, failed
2.9.3. Audit reconcile worker và retry policy
2.9.4. Simulated mode cho phát triển
2.9.5. Strict blockchain mode cho staging/production

2.10. Thiết kế ZKP
2.10.1. ZKPass commitment và proof verification
2.10.2. zkAuth Merkle root và Merkle proof
2.10.3. Stub proof mode cho phát triển
2.10.4. Real proof mode và yêu cầu verification key
Kết luận Chương 2

### Chương 3. Triển khai hệ thống

Chương này mô tả quá trình hiện thực project, kết quả kiểm thử, đánh giá bảo mật, các hạn chế hiện tại và hướng phát triển.

3.1. Môi trường và công nghệ sử dụng
3.1.1. Node.js, TypeScript và npm workspace
3.1.2. Express, Prisma và PostgreSQL
3.1.3. React, Vite và frontend build
3.1.4. Hardhat, Solidity, viem và zkSync testnet
3.1.5. circom, snarkjs và tài nguyên ZKP

3.2. Triển khai backend API
3.2.1. Cấu trúc module API
3.2.2. Auth routes: register, login, verify challenge, refresh, logout, me
3.2.3. Factor routes: TOTP, ZKPass, zkAuth, revoke factor
3.2.4. Audit routes: list, detail, stats, reconcile
3.2.5. Blockchain routes và health check
3.2.6. Middleware: request id, auth guard, rate limit, error handler

3.3. Triển khai frontend
3.3.1. Luồng đăng ký và hiển thị TOTP enrollment
3.3.2. Luồng đăng nhập và xác minh MFA
3.3.3. Trang quản lý bảo mật tài khoản
3.3.4. Trang audit dashboard
3.3.5. Quản lý access token trong memory và refresh qua cookie

3.4. Triển khai cơ sở dữ liệu và migration
3.4.1. Schema Prisma cho user và credential
3.4.2. Schema cho factor lifecycle
3.4.3. Schema cho session và MFA challenge
3.4.4. Schema cho AuthEvent và AuditAnchor
3.4.5. Migration bổ sung retry fields và chain lifecycle statuses

3.5. Triển khai smart contract
3.5.1. AuthAuditTrail
3.5.2. CommitmentRegistry
3.5.3. MerkleRootRegistry
3.5.4. Hardhat config và deploy script
3.5.5. Kiểm thử contract

3.6. Triển khai TOTP, ZKPass và zkAuth
3.6.1. Tạo và xác minh TOTP secret
3.6.2. ZKPass private key, commitment và proof
3.6.3. zkAuth TOTP secret, Merkle tree và Merkle proof
3.6.4. Đồng bộ ZKP assets cho frontend
3.6.5. Kiểm soát stub proof mode và real proof mode

3.7. Triển khai audit anchoring
3.7.1. Tạo AuthEvent khi có hành vi xác thực
3.7.2. Neo hash lên blockchain
3.7.3. Ghi AuditAnchor và cập nhật trạng thái
3.7.4. Reconcile các event queued/failed
3.7.5. Theo dõi lỗi anchor và retry

3.8. Kiểm thử hệ thống
3.8.1. Typecheck và lint
3.8.2. API tests bằng Vitest/Supertest
3.8.3. Contract tests bằng Hardhat
3.8.4. Production build
3.8.5. Release preflight
3.8.6. Dependency audit

3.9. Đánh giá bảo mật
3.9.1. Các điểm bảo mật đã đạt được
3.9.2. Các lỗi đã phát hiện và sửa trong quá trình review
3.9.3. Rủi ro còn lại khi triển khai production
3.9.4. Đánh giá tác động của dependency vulnerabilities

3.10. Hạn chế và hướng phát triển
3.10.1. CSRF hardening cho cookie-based refresh/logout
3.10.2. Hoàn thiện production ZKP assets và verifier contract
3.10.3. Nâng cấp dependency blockchain/tooling
3.10.4. Bổ sung monitoring cho audit worker
3.10.5. Hoàn thiện deployment checklist
Kết luận Chương 3
## 3. TÀI LIỆU THAM KHẢO

[1] NIST. Digital Identity Guidelines: Authentication and Authenticator Management, Special Publication 800-63B-4, 2025. Online: https://csrc.nist.gov/pubs/sp/800/63/b/4/final

[2] M'Raihi David, Machani Salah, Pei Mingliang, Rydell Johan. TOTP: Time-Based One-Time Password Algorithm, RFC 6238, IETF, 2011. Online: https://www.rfc-editor.org/info/rfc6238

[3] OWASP Foundation. Multifactor Authentication Cheat Sheet, OWASP Cheat Sheet Series. Online: https://cheatsheetseries.owasp.org/cheatsheets/Multifactor_Authentication_Cheat_Sheet.html

[4] OWASP Foundation. Authentication Cheat Sheet, OWASP Cheat Sheet Series. Online: https://cheatsheetseries.owasp.org/cheatsheets/Authentication_Cheat_Sheet.html

[5] OWASP Foundation. Authorization Cheat Sheet, OWASP Cheat Sheet Series. Online: https://cheatsheetseries.owasp.org/cheatsheets/Authorization_Cheat_Sheet.html

[6] Buterin Vitalik. Ethereum: A Next-Generation Smart Contract and Decentralized Application Platform, 2014. Online: https://ethereum.org/en/whitepaper/

[7] Solidity Project. Solidity Documentation - Security Considerations. Online: https://docs.soliditylang.org/en/latest/security-considerations.html

[8] iden3. circom 2 Documentation. Online: https://docs.circom.io/

[9] iden3. snarkjs: zkSNARK implementation in JavaScript and WASM. Online: https://github.com/iden3/snarkjs

## Phụ lục A. Ghi chú review code hiện tại

### A.1. Tổng quan project

Project hiện là TypeScript npm workspace gồm:

- `apps/api`: Express API, Prisma/PostgreSQL, auth/MFA, audit anchoring, blockchain client, ZKP verification và Vitest/Supertest tests.
- `apps/web`: React/Vite frontend, quản lý phiên đăng nhập, giao diện MFA, audit dashboard và browser-side ZKP helper.
- `apps/contracts`: Hardhat/Solidity contracts cho audit trail, commitment registry và Merkle root registry.
- `packages/shared`: type, enum, response/request contract và error code dùng chung.
- `zkp`: circuit/tooling cho zero-knowledge proof.

### A.2. Điểm bảo mật đã có

- Mật khẩu được hash bằng bcrypt.
- TOTP secret được mã hóa bằng AES-GCM với salt riêng theo bản ghi.
- Refresh token đã tách khỏi JSON response, dùng cookie HttpOnly; access token chỉ giữ trong memory phía frontend.
- API có Helmet, CORS allowlist, body limit và rate limiting.
- Audit event có hash, commitment và trạng thái anchor riêng.
- Người dùng thường chỉ xem audit event của chính mình; admin/owner có phạm vi rộng hơn.
- MFA challenge kiểm tra trạng thái, TTL, số lần thử, factor ownership và context IP/User-Agent.
- ZKPass/zkAuth có kiểm tra factor thuộc đúng user của challenge; strict mode yêu cầu chain state và real proof mode phù hợp.
- Blockchain runtime đã có `BLOCKCHAIN_MODE=simulated|strict`, `ZKPASS_PROOF_MODE=stub|real`, audit reconcile worker và release preflight script.

### A.3. Kết quả kiểm tra mới nhất

- `npm run lint`: pass.
- `npm run test`: pass, 13 test files, 94 tests.
- `npm audit --audit-level=moderate`: fail, còn 59 vulnerabilities gồm 13 low, 35 moderate, 11 high. Phần lớn đến từ dependency transitive của Hardhat/zksync/viem như `@opentelemetry/*`, `undici`, `ws`, `tmp`, `serialize-javascript`, `lodash`, `elliptic`. Không nên chạy `npm audit fix --force` nếu chưa phân tích breaking change.

### A.4. Rủi ro còn lại cần nêu trong báo cáo

- ZKPass real proof cần đầy đủ verification key, wasm/zkey phía frontend và kiểm thử production path trước khi dùng thật.
- Cookie refresh/logout hiện dựa vào SameSite/CORS; nếu production dùng cookie cross-site hoặc có domain phức tạp thì cần bổ sung CSRF token hoặc Origin validation chặt hơn.
- Dependency audit còn nhiều cảnh báo high từ toolchain blockchain; cần kế hoạch upgrade theo nhóm dependency và chạy lại contract tests.
- Secret trong `.env.example` chỉ là placeholder; mọi secret từng dùng thật cần được giữ ngoài git và rotate nếu có nguy cơ lộ.
- Blockchain strict mode cần full RPC/private key/contract address; nếu thiếu config hệ thống phải fail closed.
- Cần monitoring cho audit reconcile worker, lỗi anchor on-chain và tỷ lệ event ở trạng thái failed/queued quá lâu.
