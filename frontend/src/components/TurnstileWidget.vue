<script setup lang="ts">
import { onBeforeUnmount, onMounted, ref, watch } from "vue";

import { useLocaleStore } from "@/stores/locale";
import { useThemeStore } from "@/stores/theme";

interface TurnstileRenderOptions {
  sitekey: string;
  theme?: "auto" | "light" | "dark";
  language?: string;
  size?: "normal" | "compact" | "flexible";
  callback?: (token: string) => void;
  "expired-callback"?: () => void;
  "timeout-callback"?: () => void;
  "error-callback"?: (errorCode?: string) => void;
}

interface TurnstileApi {
  render: (container: HTMLElement, options: TurnstileRenderOptions) => string;
  reset: (widgetId?: string) => void;
  remove: (widgetId?: string) => void;
}

declare global {
  interface Window {
    turnstile?: TurnstileApi;
    __keksauthTurnstileReady?: () => void;
  }
}

const TURNSTILE_SCRIPT_SRC =
  "https://challenges.cloudflare.com/turnstile/v0/api.js?render=explicit&onload=__keksauthTurnstileReady";

let scriptPromise: Promise<TurnstileApi> | null = null;

function loadTurnstileScript(): Promise<TurnstileApi> {
  if (window.turnstile) {
    return Promise.resolve(window.turnstile);
  }
  if (scriptPromise) {
    return scriptPromise;
  }
  scriptPromise = new Promise<TurnstileApi>((resolve, reject) => {
    window.__keksauthTurnstileReady = () => {
      if (window.turnstile) {
        resolve(window.turnstile);
      } else {
        scriptPromise = null;
        reject(new Error("Turnstile API unavailable"));
      }
    };
    const script = document.createElement("script");
    script.src = TURNSTILE_SCRIPT_SRC;
    script.async = true;
    script.defer = true;
    script.onerror = () => {
      scriptPromise = null;
      script.remove();
      reject(new Error("Failed to load Turnstile script"));
    };
    document.head.appendChild(script);
  });
  return scriptPromise;
}

const props = defineProps<{
  siteKey: string;
}>();

const emit = defineEmits<{
  token: [value: string];
  error: [code?: string];
}>();

const theme = useThemeStore();
const locale = useLocaleStore();

const containerRef = ref<HTMLDivElement | null>(null);
let widgetId: string | null = null;
let disposed = false;

function cleanupWidget(): void {
  if (widgetId && window.turnstile) {
    try {
      window.turnstile.remove(widgetId);
    } catch {
      // Widget might already be removed by DOM teardown.
    }
  }
  widgetId = null;
}

async function mountWidget(): Promise<void> {
  if (!props.siteKey || !containerRef.value || disposed) {
    return;
  }
  emit("token", "");
  cleanupWidget();
  try {
    const api = await loadTurnstileScript();
    if (disposed || !containerRef.value) {
      return;
    }
    widgetId = api.render(containerRef.value, {
      sitekey: props.siteKey,
      theme: theme.resolvedScheme(),
      language: locale.locale,
      size: "flexible",
      callback: (token: string) => {
        emit("token", token);
      },
      "expired-callback": () => {
        emit("token", "");
      },
      "timeout-callback": () => {
        emit("token", "");
      },
      "error-callback": (code?: string) => {
        emit("token", "");
        emit("error", code);
      },
    });
  } catch {
    if (!disposed) {
      emit("token", "");
      emit("error", "load_failed");
    }
  }
}

function reset(): void {
  emit("token", "");
  if (widgetId && window.turnstile) {
    try {
      window.turnstile.reset(widgetId);
      return;
    } catch {
      // Fall back to remounting if reset fails.
    }
  }
  void mountWidget();
}

onMounted(() => {
  void mountWidget();
});

watch(
  () => [props.siteKey, theme.preference, theme.systemScheme, locale.locale],
  () => {
    void mountWidget();
  },
);

onBeforeUnmount(() => {
  disposed = true;
  cleanupWidget();
});

defineExpose({ reset });
</script>

<template>
  <div ref="containerRef" class="turnstile-wrap" />
</template>
