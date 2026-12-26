<script setup lang="ts">
import { AlertCircle, CheckCircle2 } from "lucide-vue-next";
import { computed, onMounted, ref } from "vue";
import { useRoute } from "vue-router";

import { ApiError, apiRequest, extractOAuthQuery } from "@/api/client";
import AuthCardLayout from "@/components/AuthCardLayout.vue";
import { useAuthStore } from "@/stores/auth";
import { useLocaleStore } from "@/stores/locale";
import type { ConsentInfo } from "@/types";

const auth = useAuthStore();
const locale = useLocaleStore();
const route = useRoute();

const consent = ref<ConsentInfo | null>(null);
const loading = ref(true);
const submitting = ref(false);
const errorMessage = ref("");

const oauthParams = computed(() => extractOAuthQuery(route.query));

onMounted(async () => {
  if (!oauthParams.value) {
    errorMessage.value = locale.t.consent.missingParams;
    loading.value = false;
    return;
  }
  try {
    consent.value = await apiRequest<ConsentInfo>(
      `/api/v1/oauth/consent-info?${oauthParams.value.toString()}`,
    );
  } catch (err) {
    errorMessage.value = err instanceof ApiError ? err.message : locale.t.consent.loadError;
  } finally {
    loading.value = false;
  }
});

async function decide(approved: boolean) {
  if (!oauthParams.value || !consent.value) return;
  submitting.value = true;
  errorMessage.value = "";
  try {
    const res = await apiRequest<{ redirect_to: string }>("/api/v1/oauth/consent", {
      method: "POST",
      body: JSON.stringify({
        client_id: oauthParams.value.get("client_id"),
        redirect_uri: oauthParams.value.get("redirect_uri"),
        scope: oauthParams.value.get("scope") || "openid profile email",
        state: oauthParams.value.get("state"),
        nonce: oauthParams.value.get("nonce"),
        code_challenge: oauthParams.value.get("code_challenge"),
        code_challenge_method: oauthParams.value.get("code_challenge_method"),
        approved,
      }),
    });
    window.location.assign(res.redirect_to);
  } catch (err) {
    errorMessage.value = err instanceof ApiError ? err.message : locale.t.consent.submitError;
    submitting.value = false;
  }
}
</script>

<template>
  <AuthCardLayout
    :title="locale.t.consent.title"
    :subtitle="locale.t.consent.subtitle(auth.user?.login ?? '', auth.user?.email ?? '')"
    :client-name="consent?.client.name"
  >
    <div v-if="loading" class="text-secondary" style="text-align: center; padding: 20px 0">
      {{ locale.t.common.loading }}
    </div>

    <div v-else-if="errorMessage" class="alert alert-danger" role="alert">
      <AlertCircle :size="16" aria-hidden="true" style="flex-shrink: 0; margin-top: 2px" />
      <span>{{ errorMessage }}</span>
    </div>

    <div v-else-if="consent" class="form-stack">
      <p class="text-secondary" style="font-size: 14px">
        {{ locale.t.consent.leadPrefix }}
        <strong style="color: var(--ink)">{{
          locale.locale === "ru" ? `«${consent.client.name}»` : `“${consent.client.name}”`
        }}</strong>{{ locale.t.consent.leadSuffix }}
      </p>

      <ul class="consent-list">
        <li v-for="scope in consent.scopes" :key="scope" class="consent-item">
          <CheckCircle2
            :size="17"
            aria-hidden="true"
            style="flex-shrink: 0; margin-top: 2px; color: var(--success-ink)"
          />
          <span>{{ locale.t.scopesConsent[scope] || scope }}</span>
        </li>
      </ul>

      <p class="field-hint break-all">
        {{ locale.t.consent.returnTo }}
        <code class="code-chip" translate="no">{{ consent.redirect_uri }}</code>
      </p>

      <div class="consent-actions">
        <button
          type="button"
          :disabled="submitting"
          class="btn btn-secondary"
          @click="decide(false)"
        >
          {{ locale.t.consent.cancel }}
        </button>
        <button
          type="button"
          :disabled="submitting"
          class="btn btn-primary"
          @click="decide(true)"
        >
          {{ submitting ? locale.t.consent.approving : locale.t.consent.approve }}
        </button>
      </div>
    </div>
  </AuthCardLayout>
</template>
