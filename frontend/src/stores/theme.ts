import { defineStore } from "pinia";
import { ref } from "vue";

export type ColorSchemePreference = "system" | "light" | "dark";

const STORAGE_KEY = "color-scheme";

function readStored(): ColorSchemePreference {
  try {
    const raw = localStorage.getItem(STORAGE_KEY);
    if (raw === "light" || raw === "dark") {
      return raw;
    }
  } catch {
    // Ignore storage access errors (private browsing, blocked site data).
  }
  return "system";
}

function getSystemScheme(): "light" | "dark" {
  return window.matchMedia("(prefers-color-scheme: dark)").matches ? "dark" : "light";
}

function applyMeta(pref: ColorSchemePreference): void {
  const meta = document.querySelector<HTMLMetaElement>('meta[name="color-scheme"]');
  if (meta) {
    meta.content = pref === "system" ? "light dark" : pref;
  }
}

export const useThemeStore = defineStore("theme", () => {
  const preference = ref<ColorSchemePreference>(readStored());
  const systemScheme = ref<"light" | "dark">(getSystemScheme());

  const mediaQuery = window.matchMedia("(prefers-color-scheme: dark)");
  mediaQuery.addEventListener("change", (event) => {
    systemScheme.value = event.matches ? "dark" : "light";
  });

  window.addEventListener("storage", (event) => {
    if (event.key === STORAGE_KEY) {
      preference.value = readStored();
      applyMeta(preference.value);
    }
  });

  applyMeta(preference.value);

  function resolvedScheme(): "light" | "dark" {
    return preference.value === "system" ? systemScheme.value : preference.value;
  }

  function setPreference(next: ColorSchemePreference): void {
    preference.value = next;
    try {
      if (next === "system") {
        localStorage.removeItem(STORAGE_KEY);
      } else {
        localStorage.setItem(STORAGE_KEY, next);
      }
    } catch {
      // Theme still applies in memory via meta tag.
    }
    applyMeta(next);
  }

  function toggle(): void {
    const current = resolvedScheme();
    const target: "light" | "dark" = current === "dark" ? "light" : "dark";
    // Revert to system default when target matches current OS preference.
    setPreference(target === systemScheme.value ? "system" : target);
  }

  return { preference, systemScheme, resolvedScheme, setPreference, toggle };
});
