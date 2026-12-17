(function () {
    'use strict';

    // ---- Lưu token ----
    // Lưu ý bảo mật: localStorage có thể bị XSS đọc. Bản demo dùng localStorage cho đơn giản;
    // hệ thống thật nên để refresh token trong cookie HttpOnly + Secure.
    const store = {
        get access() { return localStorage.getItem('accessToken'); },
        get refresh() { return localStorage.getItem('refreshToken'); },
        save(d) {
            localStorage.setItem('accessToken', d.token);
            localStorage.setItem('refreshToken', d.refreshToken);
        },
        clear() {
            localStorage.removeItem('accessToken');
            localStorage.removeItem('refreshToken');
        }
    };

    function showMessage(text, type) {
        const box = document.getElementById('message');
        if (!box) return;
        box.className = 'alert alert-' + (type || 'info');
        box.textContent = text;
    }

    async function readError(res) {
        try {
            const body = await res.json();
            return body.message || ('Lỗi ' + res.status);
        } catch (e) {
            return 'Lỗi ' + res.status;
        }
    }

    function jsonPost(url, body, withAuth) {
        const headers = { 'Content-Type': 'application/json' };
        if (withAuth && store.access) headers['Authorization'] = 'Bearer ' + store.access;
        return fetch(url, { method: 'POST', headers: headers, body: body ? JSON.stringify(body) : undefined });
    }

    // Dùng refresh token để lấy cặp token mới
    async function refreshTokens() {
        if (!store.refresh) return false;
        const res = await jsonPost('/auth/refresh', { refreshToken: store.refresh }, false);
        if (!res.ok) {
            store.clear();
            return false;
        }
        store.save(await res.json());
        return true;
    }

    // fetch kèm Bearer token; nếu 401 thì thử refresh 1 lần rồi gọi lại
    async function authFetch(url, options) {
        const build = () => {
            const opts = typeof options === 'function' ? options() : Object.assign({}, options);
            opts.headers = Object.assign({}, opts.headers, { 'Authorization': 'Bearer ' + store.access });
            return opts;
        };
        let res = await fetch(url, build());
        if (res.status === 401 && await refreshTokens()) {
            res = await fetch(url, build());
        }
        return res;
    }

    function decodeJwtPayload(token) {
        try {
            const part = token.split('.')[1].replace(/-/g, '+').replace(/_/g, '/');
            return JSON.parse(atob(part));
        } catch (e) {
            return null;
        }
    }

    // ================= Trang đăng nhập =================
    const loginForm = document.getElementById('loginForm');
    if (loginForm) {
        loginForm.addEventListener('submit', async function (e) {
            e.preventDefault();
            const res = await jsonPost('/auth/login', {
                email: document.getElementById('loginEmail').value,
                password: document.getElementById('loginPassword').value
            }, false);
            if (res.ok) {
                store.save(await res.json());
                window.location.href = '/profile';
            } else {
                showMessage(await readError(res), 'danger');
            }
        });

        document.getElementById('signupForm').addEventListener('submit', async function (e) {
            e.preventDefault();
            const res = await jsonPost('/auth/signup', {
                fullName: document.getElementById('signupName').value,
                email: document.getElementById('signupEmail').value,
                password: document.getElementById('signupPassword').value
            }, false);
            if (res.ok) {
                showMessage('Đăng ký thành công, hãy đăng nhập.', 'success');
                document.getElementById('signupForm').reset();
            } else {
                showMessage(await readError(res), 'danger');
            }
        });
    }

    // ================= Trang profile =================
    const fullName = document.getElementById('fullName');
    if (fullName) {
        function renderTokenInfo() {
            const payload = store.access ? decodeJwtPayload(store.access) : null;
            const el = document.getElementById('tokenInfo');
            if (!payload) { el.textContent = '(không có)'; return; }
            el.textContent = JSON.stringify({
                sub: payload.sub,
                roles: payload.roles,
                jti: payload.jti,
                iat: new Date(payload.iat * 1000).toLocaleString(),
                exp: new Date(payload.exp * 1000).toLocaleString()
            }, null, 2);
        }

        function goLogin() {
            store.clear();
            window.location.href = '/login';
        }

        async function loadProfile() {
            if (!store.access) { goLogin(); return; }
            const res = await authFetch('/users/me', { method: 'GET' });
            if (!res.ok) { goLogin(); return; }
            const user = await res.json();
            fullName.textContent = user.fullName;
            document.getElementById('email').textContent = user.email;
            document.getElementById('role').textContent = user.role;
            if (user.images) {
                const img = document.getElementById('avatar');
                img.src = user.images;
                img.classList.remove('d-none');
            }
            renderTokenInfo();
        }

        document.getElementById('btnRefresh').addEventListener('click', async function () {
            const ok = await refreshTokens();
            if (ok) {
                renderTokenInfo();
                showMessage('Đã cấp access token + refresh token mới (token cũ đã bị thu hồi).', 'success');
            } else {
                goLogin();
            }
        });

        document.getElementById('btnLogout').addEventListener('click', async function () {
            await authFetch('/auth/logout', function () {
                return {
                    method: 'POST',
                    headers: { 'Content-Type': 'application/json' },
                    body: JSON.stringify({ refreshToken: store.refresh })
                };
            });
            goLogin();
        });

        document.getElementById('btnLogoutAll').addEventListener('click', async function () {
            await authFetch('/auth/revoke-all', { method: 'POST' });
            goLogin();
        });

        loadProfile();
    }
})();
