# Ranh gioi on-chain/off-chain cua ZK factors doc lap

Tai lieu nay mo ta ranh gioi hien tai cua he thong. Tai khoan bat dau bang email/password; MetaMask chi duoc dung de rang buoc cac ZK factor tu nguyen voi registry on-chain.

## Luong xac thuc

```text
email/password registration
  -> password login
     -> no active ZK factor: application session (1/1)
     -> active ZK factor(s): choose ZKPass OR zkAuth
        -> login SIWE + MetaMask eth_decrypt
        -> one factor-specific Groth16 proof
        -> application session
```

Dang ky khong yeu cau MetaMask, wallet, hay ZK factor. Neu tai khoan co factor ZK dang active, password dung tao ra factor picker va challenge ngan han. Nguoi dung chon dung mot factor ZKPass hoac zkAuth; khong co flow ZKPass roi zkAuth, va khong co yeu cau cung hoan thanh ca hai proof.

## Rang buoc MetaMask

Enroll, revoke, va moi lan dung ZK factor deu co SIWE wallet proof mot lan, duoc rang buoc voi user, dia chi, IP/User-Agent, muc dich (`enroll`, `revoke`, hoac `login`), MFA challenge, va TTL.

- Factor dau tien tao `WalletBinding` cho mot dia chi MetaMask duy nhat cua tai khoan.
- Factor thu hai phai dung cung dia chi da bind; mot dia chi khac bi tu choi.
- Revoke kiem tra lai cung binding va chi thu hoi factor duoc chon. Revoke ZKPass va revoke zkAuth la doc lap.
- Khong co wallet recovery, rebind, recovery setup token, hay route recovery. Mat wallet da bind khong the duoc thay the bang flow nay.

## Du lieu on-chain

### CommitmentRegistry (ZKPass)

- Luu commitment theo `(wallet, commitment)`.
- `register` luu record duoi `msg.sender`; contract khong biet den `WalletBinding` cua API va khong the tu kiem tra binding do.
- API chi chap nhan enroll/revoke sau khi kiem tra SIWE wallet proof khop `WalletBinding`; day la policy cua ung dung, khong phai quyen han duoc contract enforce.
- `revoke` cho phep wallet cua record hoac contract owner thu hoi commitment cua bat ky wallet. Owner la quyen quan tri on-chain, khong phai recovery/rebind flow.
- Event chi chua wallet va public commitment/UID hash; khong chua email plaintext, passphrase, hay ZK secret.

### MerkleRootRegistry (zkAuth)

- Luu root theo `(wallet, root)`.
- Registry giu **root neo cua factor** — root epoch 0, ghi dung mot lan bang `setRoot` luc enroll (`zkAuthAnchorRoot`). Xoay epoch khong bao gio ghi vao day; root cua cac epoch sau chi ton tai trong database cua API va duoc continuity proof bao dam.
- `setRoot` luu root duoi `msg.sender`; tuong tu `CommitmentRegistry`, registry khong co thong tin `WalletBinding` cua API.
- API enforce SIWE proof va `WalletBinding` cho enroll/revoke, nhung `revokeRoot` cho phep wallet cua record hoac contract owner thu hoi root cua bat ky wallet.
- Khong luu TOTP generator secret, ma TOTP, leaf, tree, hay proof witness.

### AuthAuditTrail

- Neo event hash va public metadata cho audit.
- Khong phai noi verify toan bo Groth16 proof va khong thay the factor registry.

## Du lieu API va browser

| Noi luu tru | Du lieu va trach nhiem |
| --- | --- |
| API/database | Password credential hash, session, `WalletBinding`, public commitment/root, root epoch hien tai + previous-root grace cua zkAuth, factor lifecycle, ciphertext rieng cua tung factor, receipt/transaction metadata, reset-OTP hash, va audit event. |
| On-chain | Wallet-scoped ZKPass commitment hoac zkAuth anchor root (root luc enroll), va audit anchor cong khai. |
| Browser/MetaMask | MetaMask private key, ZKPass UID/secret da giai ma, zkAuth tree/TOTP material da giai ma, plaintext witness, va du lieu proving tam thoi. |

ZKPass UID duoc API sinh ngau nhien, con ZK secret duoc browser sinh bang CSPRNG. ZKPass payload va zkAuth tree payload duoc ma hoa rieng cho public encryption key cua MetaMask; API chi luu ciphertext. Khi login, SIWE xac nhan dung wallet binding, sau do `eth_decrypt` mo dung payload trong bo nho de tao proof. Khong co passphrase fallback va khong luu plaintext tree trong `localStorage`.

## Enroll va revoke factor

`GET /v1/factors/enrollment/metadata` la endpoint da xac thuc va chi tra public enrollment metadata: `chainId`, co can client transaction hay khong, va trong strict mode la dia chi registry phu hop.

Trong strict mode, browser thuc hien dung mot flow theo factor:

1. Lay authenticated public enrollment metadata.
2. Lay MetaMask enrollment proof cho dia chi bind (hoac tao binding o factor dau tien).
3. Gui mot giao dich registry cho factor duoc chon: `register` commitment cho ZKPass hoac `setRoot` cho zkAuth.
4. Cho receipt thanh cong trong browser, gui transaction hash cung request enroll; API kiem tra receipt, sender, registry dich, va state on-chain truoc khi xac nhan factor. zkAuth sau do can proof xac nhan rieng.

Browser khong goi blockchain-status de quyet dinh enrollment. Metadata public da xac thuc va receipt cua giao dich registry tuong ung la dau vao cua flow nay.

## Password reset

Password reset thay the wallet recovery. Request reset khong tiet lo email co ton tai hay khong. Voi tai khoan ton tai, API luu hash cua OTP mot lan co han va confirm hop le se doi password, revoke session dang active, nhung khong thay doi hay bypass ZK factor.

Response request reset luon la `{ status: "accepted" }` va UI khong bao gio hien OTP. Voi tai khoan ton tai, API terminal chi log development OTP kem email da mask khi API chay qua `npm run dev`; `npm start`, npm lifecycle khong dat hoac khong phai development, tai khoan khong ton tai, va production deu khong log. Sau nay Supabase hoac email provider se phu trach delivery va provider-side delivery/storage boundary.

## Gioi han bao mat

- MetaMask va browser la ranh gioi cho private key va plaintext ZK payload. API nhan ciphertext nhung khong nhan secret/tree da giai ma.
- `eth_getEncryptionPublicKey` va `eth_decrypt` la RPC MetaMask da deprecated; prototype fail closed neu wallet khong ho tro.
- Groth16 duoc verify o API; registry on-chain quan ly ownership cua commitment/root cong khai, khong la verifier trustless cua toan bo proof.
- Browser proving tai WASM/zkey lon va ton CPU/RAM; can benchmark tren thiet bi muc tieu.
- Mat wallet da bind khong co rebind path. Day la gioi han co chu y cua prototype hien tai.

## Strict deployment checklist

1. Deploy `CommitmentRegistry`, `MerkleRootRegistry`, va audit contract tren network cau hinh.
2. Dat public contract addresses, RPC, va strict-mode environment trong file `.env` bi git-ignore; khong commit private key.
3. Tao va dang nhap tai khoan chi bang password.
4. Enroll tung ZK factor tuy chon voi dia chi MetaMask da bind, xac nhan dung registry transaction va receipt cua factor do.
5. Kiem thu password-only login, factor picker, one-factor ZKPass login, one-factor zkAuth login, va revoke doc lap tung factor.
