<script setup lang="ts">
import { useLocaleStore } from "@/stores/locale";

const store = useLocaleStore();
</script>

<template>
  <div class="lang-toggle" role="group" :aria-label="store.t.common.langGroupLabel" translate="no">
    <button
      type="button"
      class="lang-option"
      :aria-pressed="store.locale === 'ru'"
      :data-active="store.locale === 'ru' ? 'true' : undefined"
      @click="store.setLocale('ru')"
    >
      RU
    </button>
    <button
      type="button"
      class="lang-option"
      :aria-pressed="store.locale === 'en'"
      :data-active="store.locale === 'en' ? 'true' : undefined"
      @click="store.setLocale('en')"
    >
      EN
    </button>
  </div>
</template>
