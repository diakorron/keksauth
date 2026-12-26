<script setup lang="ts">
import { AlertCircle, ArrowRight, Eye, EyeOff } from "lucide-vue-next";
import { Label } from "reka-ui";
import { computed, onMounted, ref } from "vue";
import { useRoute, useRouter } from "vue-router";

import { ApiError, apiRequest, extractOAuthQuery } from "@/api/client";
import AuthCardLayout from "@/components/AuthCardLayout.vue";
import { useAuthStore } from "@/stores/auth";
import { useLocaleStore } from "@/stores/locale";
import type { ClientPublicPreview } from "@/types";

const auth = useAuthStore();
const locale = useLocaleStore();
const route = useRoute();
const router = useRouter();

const loginInput = ref("");
const password = ref("");
const showPassword = ref(false);
const loading = ref(false);
const errorMessage = ref("");
const clientPreview = ref<ClientPublicPreview | null>(null);

const oauthParams = computed(() => extractOAuthQuery(route.query));

const registerLocation = computed(() => ({
  name: "register",
  query: route.query,
}));

onMounted(async () => {
  const clientId = typeof route.query.client_id === "string" ? route.query.client_id : "";
  if (clientId) {
    try {
      clientPreview.value = await apiRequest<ClientPublicPreview>(
        `/api/v1/oauth/client-preview?client_id=${encodeURIComponent(clientId)}`,
      );
    } catch {
      clientPreview.value = null;
    }
  }
});

async function submit() {
  errorMessage.value = "";
  loading.value = true;
  try {
    await auth.login(loginInput.value.trim(), password.value);
    if (oauthParams.value) {
      window.location.assign(`/oauth/authorize?${oauthParams.value.toString()}`);
      return;
    }
    await router.push("/account");
  } catch (err) {
    errorMessage.value = err instanceof ApiError ? err.message : locale.t.login.errorFallback;
  } finally {
    loading.value = false;
  }
}
</script>

<template>
  <AuthCardLayout
    :title="locale.t.login.title"
    :subtitle="
      clientPreview ? locale.t.login.subtitleClient : locale.t.login.subtitleDefault
    "
    :client-name="clientPreview?.name"
  >
    <form class="form-stack" @submit.prevent="submit">
      <div v-if="errorMessage" class="alert alert-danger" role="alert">
        <AlertCircle :size="16" aria-hidden="true" style="flex-shrink: 0; margin-top: 2px" />
        <span>{{ errorMessage }}</span>
      </div>

      <div class="field">
        <Label for="login" class="field-label">{{ locale.t.login.loginLabel }}</Label>
        <input
          id="login"
          v-model="loginInput"
          name="login"
          type="text"
          autocomplete="username"
          autocapitalize="none"
          spellcheck="false"
          enterkeyhint="next"
          required
          :placeholder="locale.t.login.loginPlaceholder"
          class="input"
        />
      </div>

      <div class="field">
        <Label for="password" class="field-label">{{ locale.t.login.passwordLabel }}</Label>
        <div class="input-password-wrap">
          <input
            id="password"
            v-model="password"
            name="password"
            :type="showPassword ? 'text' : 'password'"
            autocomplete="current-password"
            enterkeyhint="done"
            required
            :placeholder="locale.t.login.passwordPlaceholder"
            class="input"
          />
          <button
            type="button"
            class="input-password-toggle"
            :aria-label="
              showPassword ? locale.t.login.hidePassword : locale.t.login.showPassword
            "
            :aria-pressed="showPassword"
            @click="showPassword = !showPassword"
          >
            <EyeOff v-if="showPassword" :size="16" aria-hidden="true" />
            <Eye v-else :size="16" aria-hidden="true" />
          </button>
        </div>
      </div>

      <button type="submit" :disabled="loading" class="btn btn-primary btn-block">
        <span>{{ loading ? locale.t.login.submitting : locale.t.login.submit }}</span>
        <ArrowRight v-if="!loading" :size="16" aria-hidden="true" />
      </button>
    </form>

    <div class="auth-switch">
      {{ locale.t.login.noAccount }}
      <RouterLink :to="registerLocation" class="text-link">
        {{ locale.t.login.registerLink }}
      </RouterLink>
    </div>
  </AuthCardLayout>
</template>
