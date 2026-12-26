<script setup lang="ts">
import { ShieldCheck } from "lucide-vue-next";

import LanguageToggle from "@/components/LanguageToggle.vue";
import ThemeToggle from "@/components/ThemeToggle.vue";
import { useLocaleStore } from "@/stores/locale";

const locale = useLocaleStore();

defineProps<{
  title: string;
  subtitle?: string;
  clientName?: string | null;
}>();
</script>

<template>
  <div class="auth-stage">
    <div class="auth-corner-toggle">
      <LanguageToggle />
      <ThemeToggle compact />
    </div>

    <div class="auth-container">
      <header class="auth-identity">
        <span class="brand-mark brand-mark-lg">
          <ShieldCheck :size="24" aria-hidden="true" />
        </span>
        <div class="auth-wordmark" translate="no">KeksAuth</div>
        <div v-if="clientName" class="auth-context-pill">
          <span class="auth-context-dot" aria-hidden="true" />
          <span>{{ locale.t.common.signInContext(clientName) }}</span>
        </div>
      </header>

      <section id="main-content" class="auth-card" tabindex="-1">
        <h1 class="auth-card-title">{{ title }}</h1>
        <p v-if="subtitle" class="auth-card-subtitle">{{ subtitle }}</p>
        <div class="auth-card-body">
          <slot />
        </div>
      </section>

      <footer class="auth-footer">{{ locale.t.common.authFooter }}</footer>
    </div>

    <div class="auth-repo-footer">
      <a
        href="https://github.com/diakorron/keksauth"
        target="_blank"
        rel="noopener noreferrer"
        class="auth-repo-link"
        :aria-label="locale.t.common.githubRepoLabel"
      >
        <svg viewBox="0 0 16 16" width="14" height="14" fill="currentColor" aria-hidden="true">
          <path
            d="M8 0C3.58 0 0 3.58 0 8c0 3.54 2.29 6.53 5.47 7.59.4.07.55-.17.55-.38 0-.19-.01-.82-.01-1.49-2.01.37-2.53-.49-2.69-.94-.09-.23-.48-.94-.82-1.13-.28-.15-.68-.52-.01-.53.63-.01 1.08.58 1.23.82.72 1.21 1.87.87 2.33.66.07-.52.28-.87.51-1.07-1.78-.2-3.64-.89-3.64-3.95 0-.87.31-1.59.82-2.15-.08-.2-.36-1.02.08-2.12 0 0 .67-.21 2.2.82.64-.18 1.32-.27 2-.27s1.36.09 2 .27c1.53-1.04 2.2-.82 2.2-.82.44 1.1.16 1.92.08 2.12.51.56.82 1.27.82 2.15 0 3.07-1.87 3.75-3.65 3.95.29.25.54.73.54 1.48 0 1.07-.01 1.93-.01 2.2 0 .21.15.46.55.38A8.01 8.01 0 0 0 16 8c0-4.42-3.58-8-8-8Z"
          />
        </svg>
        <span>GitHub</span>
      </a>
    </div>
  </div>
</template>
