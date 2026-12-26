<script setup lang="ts">
import { AlertCircle, ArrowRight, Eye, EyeOff } from "lucide-vue-next";
import { Label } from "reka-ui";
import { computed, onMounted, ref } from "vue";
import { useRoute, useRouter } from "vue-router";

import { ApiError, apiRequest, extractOAuthQuery } from "@/api/client";
import AuthCardLayout from "@/components/AuthCardLayout.vue";
import TurnstileWidget from "@/components/TurnstileWidget.vue";
import { useAuthStore } from "@/stores/auth";
import { useLocaleStore } from "@/stores/locale";
import type { ClientPublicPreview } from "@/types";

const auth = useAuthStore();
const locale = useLocaleStore();
const route = useRoute();
const router = useRouter();

const loginInput = ref("");
const email = ref("");
const password = ref("");
const showPassword = ref(false);
const loading = ref(false);
const errorMessage = ref("");
const clientPreview = ref<ClientPublicPreview | null>(null);
const turnstileToken = ref("");
const turnstileRef = ref<InstanceType<typeof TurnstileWidget> | null>(null);

const turnstileSiteKey = computed(() =>
  auth.publicConfig?.turnstile_enabled ? auth.publicConfig.turnstile_site_key : null,
);

const oauthParams = computed(() => extractOAuthQuery(route.query));

const loginLocation = computed(() => ({
  name: "login",
  query: route.query,
}));

onMounted(async () => {
  const clientId = typeof route.query.client_id === "string" ? route.query.client_id : "";
  await Promise.all([
    auth.fetchPublicConfig(),
    clientId
      ? apiRequest<ClientPublicPreview>(
          `/api/v1/oauth/client-preview?client_id=${encodeURIComponent(clientId)}`,
        )
          .then((preview) => {
            clientPreview.value = preview;
          })
          .catch(() => {
            clientPreview.value = null;
          })
      : Promise.resolve(),
  ]);
});

function onTurnstileToken(token: string) {
  turnstileToken.value = token;
  if (token && errorMessage.value === locale.t.common.turnstileError) {
    errorMessage.value = "";
  }
}

function onTurnstileError() {
  errorMessage.value = locale.t.common.turnstileError;
}

async function submit() {
  errorMessage.value = "";
  loading.value = true;
  try {
    await auth.register(
      loginInput.value.trim(),
      email.value.trim(),
      password.value,
      turnstileSiteKey.value ? turnstileToken.value : undefined,
    );
    if (oauthParams.value) {
      window.location.assign(`/oauth/authorize?${oauthParams.value.toString()}`);
      return;
    }
    await router.push("/account");
  } catch (err) {
    errorMessage.value = err instanceof ApiError ? err.message : locale.t.register.errorFallback;
    if (turnstileSiteKey.value) {
      turnstileRef.value?.reset();
    }
  } finally {
    loading.value = false;
  }
}
</script>

<template>
  <AuthCardLayout
    :title="locale.t.register.title"
    :subtitle="locale.t.register.subtitle"
    :client-name="clientPreview?.name"
  >
    <form class="form-stack" @submit.prevent="submit">
      <div v-if="errorMessage" class="alert alert-danger" role="alert">
        <AlertCircle :size="16" aria-hidden="true" style="flex-shrink: 0; margin-top: 2px" />
        <span>{{ errorMessage }}</span>
      </div>

      <div class="field">
        <Label for="reg-login" class="field-label">{{ locale.t.register.loginLabel }}</Label>
        <input
          id="reg-login"
          v-model="loginInput"
          name="login"
          type="text"
          autocomplete="username"
          autocapitalize="none"
          spellcheck="false"
          enterkeyhint="next"
          required
          minlength="3"
          maxlength="64"
          :placeholder="locale.t.register.loginPlaceholder"
          class="input"
        />
      </div>

      <div class="field">
        <Label for="reg-email" class="field-label">{{ locale.t.register.emailLabel }}</Label>
        <span id="reg-email-hint" class="field-hint">{{ locale.t.register.emailHint }}</span>
        <input
          id="reg-email"
          v-model="email"
          name="email"
          type="email"
          autocomplete="email"
          spellcheck="false"
          enterkeyhint="next"
          aria-describedby="reg-email-hint"
          required
          :placeholder="locale.t.register.emailPlaceholder"
          class="input"
        />
      </div>

      <div class="field">
        <Label for="reg-password" class="field-label">{{ locale.t.register.passwordLabel }}</Label>
        <div class="input-password-wrap">
          <input
            id="reg-password"
            v-model="password"
            name="password"
            :type="showPassword ? 'text' : 'password'"
            autocomplete="new-password"
            enterkeyhint="done"
            required
            minlength="8"
            maxlength="128"
            :placeholder="locale.t.register.passwordPlaceholder"
            class="input"
          />
          <button
            type="button"
            class="input-password-toggle"
            :aria-label="
              showPassword ? locale.t.register.hidePassword : locale.t.register.showPassword
            "
            :aria-pressed="showPassword"
            @click="showPassword = !showPassword"
          >
            <EyeOff v-if="showPassword" :size="16" aria-hidden="true" />
            <Eye v-else :size="16" aria-hidden="true" />
          </button>
        </div>
      </div>

      <TurnstileWidget
        v-if="turnstileSiteKey"
        ref="turnstileRef"
        :site-key="turnstileSiteKey"
        @token="onTurnstileToken"
        @error="onTurnstileError"
      />

      <button
        type="submit"
        :disabled="loading || (Boolean(turnstileSiteKey) && !turnstileToken)"
        class="btn btn-primary btn-block"
      >
        <span>{{ loading ? locale.t.register.submitting : locale.t.register.submit }}</span>
        <ArrowRight v-if="!loading" :size="16" aria-hidden="true" />
      </button>
    </form>

    <div class="auth-switch">
      {{ locale.t.register.hasAccount }}
      <RouterLink :to="loginLocation" class="text-link">
        {{ locale.t.register.loginLink }}
      </RouterLink>
    </div>
  </AuthCardLayout>
</template>
