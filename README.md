# JWT với Nimbus JOSE + JWT, Refresh Token & Revoke Token (Spring Boot 3 / Security 6 / SQL Server)

Bài tập môn **Lập trình Web (WEBPR330479)** - dựa trên bài giảng *Json Web Token* của ThS. Nguyễn Hữu Trung.

| Yêu cầu | Đã thực hiện |
|---|---|
| 1. Làm bài ví dụ trong bài giảng JWT | Đăng ký, đăng nhập, `/users/me`, `/users`, filter JWT, SecurityConfig stateless, xử lý exception, giao diện `login.html` / `profile.html` gọi AJAX |
| 2. Dùng thư viện Nimbus thay thế jjwt | `JwtService` dùng `SignedJWT`, `MACSigner`, `MACVerifier` (HS256) của `com.nimbusds:nimbus-jose-jwt` |
| 3. Quản lý token trong database | Bảng `refresh_tokens` (refresh token + rotation + reuse detection) và `revoked_tokens` (blacklist access token theo `jti`); API refresh / logout / revoke / revoke-all |

## 1. Yêu cầu môi trường

- JDK **17**
- Maven 3.9+ (kiểm tra: `mvn -v`)
- SQL Server (bật TCP/IP, cổng 1433, cho phép đăng nhập SQL Server Authentication)
- VS Code + **Extension Pack for Java** + **Spring Boot Extension Pack** (tùy chọn: **REST Client** để chạy file `requests.http`)

## 2. Cài đặt & chạy

1. Tạo database: chạy file `database/create_database.sql` (hoặc `CREATE DATABASE jwt_demo;`). Các bảng sẽ do Hibernate tự tạo.
2. Copy `secrets.properties.example` thành `secrets.properties` (cùng thư mục `pom.xml`) rồi điền mật khẩu SQL Server và JWT secret của bạn.
   File này đã nằm trong `.gitignore`, **không bị đẩy lên GitHub**. Có thể dùng biến môi trường thay thế: `DB_USERNAME`, `DB_PASSWORD`, `JWT_SECRET`.
3. Nếu SQL Server dùng instance/port khác, sửa `spring.datasource.url` trong `src/main/resources/application.properties`.
4. Chạy:
   ```bash
   mvn spring-boot:run
   ```
   Hoặc mở **Spring Boot Dashboard** trong VS Code, bấm Run ở project `jwt-nimbus-demo`. Ứng dụng chạy tại http://localhost:8005
5. Chạy unit test: `mvn test`

Giao diện: http://localhost:8005/login  (đăng ký -> đăng nhập -> trang `/profile`).
Test API bằng Postman hoặc mở file `requests.http` bằng REST Client.

## 3. Cấu trúc project

```
src/main/java/vn/iotstar
├── configs        ApplicationConfiguration, SecurityConfiguration, JsonSecurityErrorHandler
├── controllers    AuthenticationController (/auth/**), UserController (/users/**), PageController
├── entity         User, RefreshToken, RevokedToken
├── exception      GlobalExceptionHandler + các exception riêng
├── filter         JwtAuthenticationFilter
├── models         DTO: LoginUserModel, RegisterUserModel, LoginResponse, ...
├── repository     UserRepository, RefreshTokenRepository, RevokedTokenRepository
├── services       JwtService (Nimbus), RefreshTokenService, TokenBlacklistService, AuthenticationService, UserService
└── tasks          TokenCleanupTask (dọn token hết hạn lúc 03:00 mỗi ngày)
```

## 4. Danh sách API

| Method | URL | Cần token | Mô tả |
|---|---|---|---|
| POST | `/auth/signup` | Không | Đăng ký `{email, password, fullName}` |
| POST | `/auth/login` | Không | Đăng nhập `{email, password}` -> `{token, refreshToken, tokenType, expiresIn}` (`expiresIn` tính bằng **giây**) |
| POST | `/auth/refresh` | Không | `{refreshToken}` -> cặp token mới, refresh token cũ bị thu hồi |
| POST | `/auth/logout` | Access token | Thu hồi access token hiện tại (+ refresh token nếu gửi kèm `{refreshToken}`) |
| POST | `/auth/revoke` | Access token | Thu hồi 1 refresh token của chính mình `{refreshToken}` |
| POST | `/auth/revoke-all` | Access token | Đăng xuất mọi thiết bị: thu hồi mọi refresh token + access token hiện tại |
| GET | `/users/me` | Access token | Thông tin người dùng hiện tại |
| GET | `/users` | Access token | Danh sách người dùng |

Gọi API có bảo vệ: header `Authorization: Bearer <access token>`.

## 5. Cách hoạt động của quản lý token

- **Access token**: JWT ký HS256, sống 15 phút. Payload: `iss`, `sub` (email), `jti` (mã duy nhất), `iat`, `exp`, `roles`.
- **Refresh token**: chuỗi ngẫu nhiên 48 byte, sống 7 ngày. DB chỉ lưu **SHA-256** của nó (bảng `refresh_tokens`), token gốc chỉ trả cho client 1 lần.
- **Rotation**: mỗi lần `/auth/refresh`, token cũ bị đánh dấu `revoked`, token mới được cấp.
- **Reuse detection**: nếu ai đó dùng lại refresh token đã bị thu hồi (dấu hiệu bị đánh cắp) thì **toàn bộ** refresh token của user bị thu hồi, buộc đăng nhập lại.
- **Revoke access token**: `jti` của access token được ghi vào bảng `revoked_tokens` (kèm thời điểm hết hạn). `JwtAuthenticationFilter` kiểm tra bảng này trên mỗi request. Bản ghi được dọn tự động sau khi token hết hạn.

Các bảng:

| Bảng | Cột chính |
|---|---|
| `users` | id, full_name, email (unique), images, password (BCrypt), role, enabled, created_at, updated_at |
| `refresh_tokens` | id, token_hash (unique), user_id, expires_at, revoked, revoked_at, created_at |
| `revoked_tokens` | jti (PK), expires_at, revoked_at |

Mã lỗi: `401` (sai thông tin đăng nhập, thiếu/sai/hết hạn/bị thu hồi token, refresh token không hợp lệ), `403` (tài khoản bị khóa, không đủ quyền), `409` (email đã tồn tại), `400` (dữ liệu không hợp lệ).

## 6. Những điểm khác / sửa so với slide

- Thay **jjwt** bằng **Nimbus JOSE + JWT** (`JwtService`). Chỉ chấp nhận `alg = HS256`, từ chối `none` và các thuật toán khác; kiểm tra thêm `iss`, `exp`.
- Thời gian hết hạn lấy từ cấu hình (slide viết cứng 30 giờ nên cấu hình 1 giờ không có tác dụng).
- Thống nhất tên property `security.jwt.secret` (slide viết lúc `secret-key`, lúc `secretkey`).
- Không trả `password` ra response: dùng `UserResponse` thay vì trả thẳng entity `User`.
- `images` cho phép null (slide đặt `nullable = false` nhưng khi đăng ký không gán giá trị nên lỗi).
- Mã lỗi nhất quán: token sai / hết hạn đều trả **401** (slide bảng ghi 401 nhưng code trả 403). Token sai định dạng cũng trả 401 thay vì 500.
- Trang giao diện đổi thành `/login` và `/profile` để không nhầm với API `/users/**`.
- Secret key và mật khẩu DB không để trong code: đặt trong `secrets.properties` hoặc biến môi trường.
- Lưu ý: demo lưu token trong `localStorage` cho đơn giản (dễ bị XSS). Hệ thống thật nên đặt refresh token trong cookie `HttpOnly` + `Secure`, và luôn dùng HTTPS.

## 7. Đưa lên GitHub và nộp bài

```bash
git init
git add .
git status        # kiểm tra KHÔNG có secrets.properties trong danh sách
git commit -m "JWT Nimbus + refresh token + revoke token"
git branch -M main
git remote add origin https://github.com/<tai-khoan>/<ten-repo>.git
git push -u origin main
```

Tạo repository trống trên GitHub trước, copy link repo rồi nộp lên **utexlms**.
