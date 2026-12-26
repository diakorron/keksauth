<script setup lang="ts">
import { Moon, Sun } from "lucide-vue-next";

import { useLocaleStore } from "@/stores/locale";
import { useThemeStore } from "@/stores/theme";

const theme = useThemeStore();
const locale = useLocaleStore();

defineProps<{
  compact?: boolean;
}>();
</script>

<template>
  <button
    type="button"
    class="theme-toggle"
    :aria-label="
      theme.resolvedScheme() === 'dark'
        ? locale.t.common.themeToLight
        : locale.t.common.themeToDark
    "
    @click="theme.toggle()"
  >
    <span class="theme-icon-dark">
      <Moon :size="16" aria-hidden="true" />
      <span v-if="!compact">{{ locale.t.common.themeDark }}</span>
    </span>
    <span class="theme-icon-light">
      <Sun :size="16" aria-hidden="true" />
      <span v-if="!compact">{{ locale.t.common.themeLight }}</span>
    </span>
  </button>
</template>
