// localStorage 按端口隔离，沿用旧键以保留登录；Cookie 不按端口隔离，需使用本项目独立名称。
export const TOKEN_STORAGE_KEY = "artex_token";
export const AUTH_COOKIE_NAME = "codescan_token";
export const LEGACY_AUTH_COOKIE_NAME = "artex_token";
const COOKIE_MAX_AGE = 7 * 24 * 60 * 60;

function syncAuthCookie(token: string) {
  const pair = `${AUTH_COOKIE_NAME}=${encodeURIComponent(token)}`;
  if (document.cookie.split(";").some((item) => item.trim() === pair)) return;
  document.cookie = `${pair}; path=/; max-age=${COOKIE_MAX_AGE}; SameSite=Lax`;
}

export function readAuthToken(): string | null {
  if (typeof window === "undefined") return null;
  const token = localStorage.getItem(TOKEN_STORAGE_KEY);
  // 已登录用户刷新后迁移 Cookie，不要求重新登录、不改写原 Artex 的 Cookie。
  if (token) syncAuthCookie(token);
  return token;
}

export function storeAuthToken(token: string) {
  localStorage.setItem(TOKEN_STORAGE_KEY, token);
  syncAuthCookie(token);
}

export function clearAuthToken() {
  if (typeof window === "undefined") return;
  localStorage.removeItem(TOKEN_STORAGE_KEY);
  document.cookie = `${AUTH_COOKIE_NAME}=; path=/; max-age=0`;
}
