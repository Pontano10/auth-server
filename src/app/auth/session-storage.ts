export class SessionStorageUnavailable extends Error {}

/** Storage denial must disable login, not crash the public landing page. */
export const sessionStorageSafe: Storage = {
  get length() {
    try {
      return window.sessionStorage.length;
    } catch {
      return 0;
    }
  },
  clear() {
    try {
      window.sessionStorage.clear();
    } catch {
      /* inaccessible storage */
    }
  },
  key(index: number) {
    try {
      return window.sessionStorage.key(index);
    } catch {
      return null;
    }
  },
  getItem(key: string) {
    try {
      return window.sessionStorage.getItem(key);
    } catch {
      return null;
    }
  },
  removeItem(key: string) {
    try {
      window.sessionStorage.removeItem(key);
    } catch {
      /* inaccessible storage */
    }
  },
  setItem(key: string, value: string) {
    try {
      window.sessionStorage.setItem(key, value);
    } catch {
      throw new SessionStorageUnavailable('El navegador ha bloqueado el almacenamiento de sesión.');
    }
  },
};
