import { defineStore } from "pinia";
import { ref } from "vue";

import { ApiError, apiRequest } from "@/api/client";
import type { AuthPublicConfig, User } from "@/types";

const authChannel =
  typeof BroadcastChannel !== "undefined" ? new BroadcastChannel("keksauth_auth") : null;

export const useAuthStore = defineStore("auth", () => {
  const user = ref<User | null>(null);
  const loaded = ref(false);
  const publicConfig = ref<AuthPublicConfig | null>(null);

  if (authChannel) {
    authChannel.addEventListener("message", (event) => {
      if (event.data === "logout") {
        user.value = null;
        if (window.location.pathname !== "/login" && window.location.pathname !== "/register") {
          window.location.assign("/login");
        }
      }
    });
  }

  async function fetchMe(): Promise<User | null> {
    try {
      user.value = await apiRequest<User>("/api/v1/auth/me");
    } catch (err) {
      if (err instanceof ApiError && err.status === 401) {
        user.value = null;
      } else {
        user.value = null;
      }
    } finally {
      loaded.value = true;
    }
    return user.value;
  }

  async function fetchPublicConfig(): Promise<AuthPublicConfig> {
    if (publicConfig.value) {
      return publicConfig.value;
    }
    try {
      publicConfig.value = await apiRequest<AuthPublicConfig>("/api/v1/auth/config");
    } catch {
      return { turnstile_enabled: false, turnstile_site_key: null };
    }
    return publicConfig.value;
  }

  async function login(
    login: string,
    password: string,
    turnstileToken?: string | null,
  ): Promise<User> {
    const payload: Record<string, string> = { login, password };
    if (turnstileToken) {
      payload.turnstile_token = turnstileToken;
    }
    const loggedIn = await apiRequest<User>("/api/v1/auth/login", {
      method: "POST",
      body: JSON.stringify(payload),
    });
    user.value = loggedIn;
    loaded.value = true;
    return loggedIn;
  }

  async function register(
    login: string,
    email: string,
    password: string,
    turnstileToken?: string | null,
  ): Promise<User> {
    const payload: Record<string, string> = { login, email, password };
    if (turnstileToken) {
      payload.turnstile_token = turnstileToken;
    }
    const created = await apiRequest<User>("/api/v1/auth/register", {
      method: "POST",
      body: JSON.stringify(payload),
    });
    user.value = created;
    loaded.value = true;
    return created;
  }

  function broadcastLogout(): void {
    authChannel?.postMessage("logout");
  }

  async function logout(): Promise<void> {
    await apiRequest<void>("/api/v1/auth/logout", { method: "POST" });
    user.value = null;
    broadcastLogout();
  }

  return {
    user,
    loaded,
    publicConfig,
    fetchMe,
    fetchPublicConfig,
    login,
    register,
    logout,
    broadcastLogout,
  };
});
