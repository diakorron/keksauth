<script setup lang="ts">
import { LayoutGrid, LogOut, ShieldCheck, UserCircle2, X } from "lucide-vue-next";
import {
  ToastClose,
  ToastDescription,
  ToastProvider,
  ToastRoot,
  ToastTitle,
  ToastViewport,
} from "reka-ui";
import { computed, watch } from "vue";
import { useRoute, useRouter } from "vue-router";

import LanguageToggle from "@/components/LanguageToggle.vue";
import ThemeToggle from "@/components/ThemeToggle.vue";
import { useAuthStore } from "@/stores/auth";
import { useLocaleStore } from "@/stores/locale";
import { useToastStore } from "@/stores/toast";

const auth = useAuthStore();
const locale = useLocaleStore();
const toast = useToastStore();
const route = useRoute();
const router = useRouter();

const isAuthScreen = computed(() =>
  ["login", "register", "consent"].includes(String(route.name || "")),
);

watch(
  () => [locale.locale, route.name],
  () => {
    const key = typeof route.name === "string" ? route.name : "";
    const titles = locale.t.meta.titles as Record<string, string>;
    document.title = titles[key] ?? titles.default;
  },
  { immediate: true },
);

async function handleLogout() {
  await auth.logout();
  await router.push("/login");
}
</script>

<template>
  <ToastProvider :duration="3500" :label="locale.t.common.notifications">
    <div class="app-shell">
      <a href="#main-content" class="skip-link">{{ locale.t.common.skipToContent }}</a>

      <header v-if="!isAuthScreen && auth.user" class="app-header">
        <div class="header-inner">
          <div class="header-left">
            <RouterLink to="/account" class="brand" translate="no">
              <span class="brand-mark">
                <ShieldCheck :size="18" aria-hidden="true" />
              </span>
              <span>KeksAuth</span>
            </RouterLink>

            <nav class="header-nav" :aria-label="locale.t.nav.mainAria">
              <RouterLink to="/account" class="nav-link">
                <UserCircle2 :size="16" aria-hidden="true" />
                <span>{{ locale.t.nav.account }}</span>
              </RouterLink>
              <RouterLink v-if="auth.user.is_admin" to="/admin/clients" class="nav-link">
                <LayoutGrid :size="16" aria-hidden="true" />
                <span>{{ locale.t.nav.clients }}</span>
              </RouterLink>
            </nav>
          </div>

          <div class="header-right">
            <div class="header-user">
              <div class="header-user-login" translate="no">{{ auth.user.login }}</div>
              <div class="header-user-email" translate="no">{{ auth.user.email }}</div>
            </div>
            <LanguageToggle />
            <ThemeToggle compact />
            <button type="button" class="btn btn-secondary btn-sm" @click="handleLogout">
              <LogOut :size="15" aria-hidden="true" />
              <span class="nav-label-mobile-hide">{{ locale.t.nav.logout }}</span>
            </button>
          </div>
        </div>
      </header>

      <main :id="!isAuthScreen && auth.user ? 'main-content' : undefined" class="app-main">
        <RouterView />
      </main>
    </div>

    <ToastRoot
      v-for="item in toast.items"
      :key="item.id"
      :open="item.open"
      class="toast-root"
      :data-variant="item.variant"
      @update:open="(val) => { if (!val) toast.dismiss(item.id); }"
    >
      <div>
        <ToastTitle class="toast-title">{{ item.title }}</ToastTitle>
        <ToastDescription v-if="item.description" class="toast-description">
          {{ item.description }}
        </ToastDescription>
      </div>
      <ToastClose class="btn-icon btn-icon-plain" :aria-label="locale.t.common.closeNotification">
        <X :size="15" aria-hidden="true" />
      </ToastClose>
    </ToastRoot>

    <ToastViewport class="toast-viewport" />
  </ToastProvider>
</template>
