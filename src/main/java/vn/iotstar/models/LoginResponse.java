package vn.iotstar.models;

/**
 * @param token        access token (JWT)
 * @param refreshToken refresh token (chuỗi ngẫu nhiên, lưu hash trong DB)
 * @param tokenType    luôn là "Bearer"
 * @param expiresIn    thời gian sống của access token, tính bằng GIÂY
 */
public record LoginResponse(String token, String refreshToken, String tokenType, long expiresIn) {
}
