-- Chạy file này 1 lần trong SSMS / Azure Data Studio / VS Code (SQL Server extension).
-- Các bảng (users, refresh_tokens, revoked_tokens) sẽ do Hibernate tự tạo khi chạy ứng dụng
-- (spring.jpa.hibernate.ddl-auto=update).
IF DB_ID(N'jwt_demo') IS NULL
    CREATE DATABASE jwt_demo;
GO
