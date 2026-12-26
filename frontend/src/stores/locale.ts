import { defineStore } from "pinia";
import { computed, ref } from "vue";

import { type Locale, MESSAGES } from "@/i18n/messages";

const STORAGE_KEY = "locale";

function detectBrowserLocale(): Locale {
  const candidates =
    navigator.languages && navigator.languages.length > 0
      ? navigator.languages
      : [navigator.language];
  for (const lang of candidates) {
    const normalized = (lang || "").toLowerCase();
    if (normalized.startsWith("ru")) return "ru";
    if (normalized.startsWith("en")) return "en";
  }
  return "ru";
}

function readStored(): Locale {
  try {
    const raw = localStorage.getItem(STORAGE_KEY);
    if (raw === "ru" || raw === "en") {
      return raw;
    }
  } catch {
    // Ignore storage access errors (private browsing, blocked site data).
  }
  return detectBrowserLocale();
}

function applyLang(next: Locale): void {
  document.documentElement.lang = next;
}

export const useLocaleStore = defineStore("locale", () => {
  const locale = ref<Locale>(readStored());
  const t = computed(() => MESSAGES[locale.value]);
  const intlTag = computed(() => (locale.value === "ru" ? "ru-RU" : "en-US"));

  applyLang(locale.value);

  window.addEventListener("storage", (event) => {
    if (event.key === STORAGE_KEY) {
      const next = readStored();
      locale.value = next;
      applyLang(next);
    }
  });

  function setLocale(next: Locale): void {
    if (locale.value === next) return;
    locale.value = next;
    try {
      localStorage.setItem(STORAGE_KEY, next);
    } catch {
      // Locale still applies in memory.
    }
    applyLang(next);
  }

  return { locale, t, intlTag, setLocale };
});
