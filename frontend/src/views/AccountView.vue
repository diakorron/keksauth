<script setup lang="ts">
import { Check, KeyRound, Link2Off, Mail, Monitor, Shield, ShieldCheck, Trash2, X } from "lucide-vue-next";
import {
  DialogClose,
  DialogContent,
  DialogDescription,
  DialogOverlay,
  DialogPortal,
  DialogRoot,
  DialogTitle,
  Label,
} from "reka-ui";
import { computed, onMounted, ref } from "vue";

import { ApiError, apiRequest } from "@/api/client";
import { useAuthStore } from "@/stores/auth";
import { useLocaleStore } from "@/stores/locale";
import { useToastStore } from "@/stores/toast";
import type { ConnectedApp, SessionInfo, User } from "@/types";

const auth = useAuthStore();
const locale = useLocaleStore();
const toast = useToastStore();

const dateFormatter = computed(
  () =>
    new Intl.DateTimeFormat(locale.intlTag, {
      day: "2-digit",
      month: "2-digit",
      year: "numeric",
      hour: "2-digit",
      minute: "2-digit",
    }),
);

const email = ref(auth.user?.email || "");
const emailMessage = ref("");
const emailError = ref("");
const savingEmail = ref(false);

const currentPassword = ref("");
const newPassword = ref("");
const passMessage = ref("");
const passError = ref("");
const savingPass = ref(false);

const sessions = ref<SessionInfo[]>([]);
const connectedApps = ref<ConnectedApp[]>([]);
const appsError = ref("");
const appPendingRevoke = ref<ConnectedApp | null>(null);

async function loadSessions() {
  sessions.value = await apiRequest<SessionInfo[]>("/api/v1/auth/sessions");
}

async function loadConnectedApps() {
  connectedApps.value = await apiRequest<ConnectedApp[]>("/api/v1/auth/connected-apps");
}

onMounted(async () => {
  await Promise.all([loadSessions(), loadConnectedApps()]);
});

async function saveEmail() {
  emailMessage.value = "";
  emailError.value = "";
  savingEmail.value = true;
  try {
    const updated = await apiRequest<User>("/api/v1/auth/me", {
      method: "PATCH",
      body: JSON.stringify({ email: email.value.trim() }),
    });
    auth.user = updated;
    emailMessage.value = locale.t.account.emailUpdated;
    toast.show(locale.t.account.emailUpdated, { variant: "success" });
  } catch (err) {
    emailError.value = err instanceof ApiError ? err.message : locale.t.account.emailError;
  } finally {
    savingEmail.value = false;
  }
}

async function savePassword() {
  passMessage.value = "";
  passError.value = "";
  savingPass.value = true;
  try {
    await apiRequest<void>("/api/v1/auth/change-password", {
      method: "POST",
      body: JSON.stringify({
        current_password: currentPassword.value,
        new_password: newPassword.value,
      }),
    });
    currentPassword.value = "";
    newPassword.value = "";
    passMessage.value = locale.t.account.passwordUpdated;
    toast.show(locale.t.account.passwordUpdatedToast, {
      description: locale.t.account.passwordUpdatedDesc,
      variant: "success",
    });
    await Promise.all([loadSessions(), loadConnectedApps()]);
  } catch (err) {
    passError.value = err instanceof ApiError ? err.message : locale.t.account.passwordError;
  } finally {
    savingPass.value = false;
  }
}

async function revokeSession(sessionId: string) {
  await apiRequest<void>(`/api/v1/auth/sessions/${sessionId}`, { method: "DELETE" });
  await loadSessions();
  toast.show(locale.t.account.sessionTerminated);
}

async function confirmRevokeApp() {
  if (!appPendingRevoke.value) return;
  const target = appPendingRevoke.value;
  appsError.value = "";
  try {
    await apiRequest<void>(`/api/v1/auth/connected-apps/${encodeURIComponent(target.client_id)}`, {
      method: "DELETE",
    });
    appPendingRevoke.value = null;
    await loadConnectedApps();
    toast.show(locale.t.account.revokedToast(target.name), {
      description: locale.t.account.revokedToastDesc,
      variant: "success",
    });
  } catch (err) {
    appsError.value = err instanceof ApiError ? err.message : locale.t.account.revokeError;
    appPendingRevoke.value = null;
  }
}

function formatDate(iso: string) {
  return dateFormatter.value.format(new Date(iso));
}
</script>

<template>
  <div class="page">
    <div class="page-header">
      <div>
        <h1 class="page-title">{{ locale.t.account.title }}</h1>
        <p class="page-subtitle">{{ locale.t.account.subtitle }}</p>
      </div>
      <div v-if="auth.user">
        <span :class="['badge', auth.user.is_admin ? 'badge-solid' : 'badge-neutral']">
          <Shield :size="13" aria-hidden="true" />
          <span>{{
            auth.user.is_admin ? locale.t.common.roleAdmin : locale.t.common.roleUser
          }}</span>
        </span>
      </div>
    </div>

    <div class="grid-2">
      <section class="card">
        <div class="card-head">
          <h2 class="card-title-row">
            <Mail :size="18" aria-hidden="true" />
            <span>{{ locale.t.account.profileTitle }}</span>
          </h2>
        </div>

        <form class="form-stack" @submit.prevent="saveEmail">
          <div class="field">
            <Label for="profile-login" class="field-label">{{
              locale.t.account.loginLabel
            }}</Label>
            <input
              id="profile-login"
              :value="auth.user?.login || ''"
              type="text"
              readonly
              class="input input-readonly"
              translate="no"
            />
          </div>

          <div class="field">
            <div class="field-head">
              <Label for="profile-email" class="field-label">{{
                locale.t.account.emailLabel
              }}</Label>
              <span class="badge badge-warning">{{ locale.t.common.unverifiedBadge }}</span>
            </div>
            <input
              id="profile-email"
              v-model="email"
              name="email"
              type="email"
              autocomplete="email"
              spellcheck="false"
              required
              class="input"
            />
          </div>

          <p v-if="emailError" class="inline-status-error" role="alert">{{ emailError }}</p>
          <p v-if="emailMessage" class="inline-status-success" aria-live="polite">
            <Check :size="15" aria-hidden="true" />
            <span>{{ emailMessage }}</span>
          </p>

          <div>
            <button type="submit" :disabled="savingEmail" class="btn btn-primary">
              {{ savingEmail ? locale.t.account.savingEmail : locale.t.account.saveEmail }}
            </button>
          </div>
        </form>
      </section>

      <section class="card">
        <div class="card-head">
          <h2 class="card-title-row">
            <KeyRound :size="18" aria-hidden="true" />
            <span>{{ locale.t.account.passwordTitle }}</span>
          </h2>
        </div>

        <form class="form-stack" @submit.prevent="savePassword">
          <input
            type="text"
            name="username"
            :value="auth.user?.login || ''"
            autocomplete="username"
            class="visually-hidden"
            tabindex="-1"
            aria-hidden="true"
          />

          <div class="field">
            <Label for="curr-pass" class="field-label">{{
              locale.t.account.currentPassword
            }}</Label>
            <input
              id="curr-pass"
              v-model="currentPassword"
              name="current_password"
              type="password"
              required
              autocomplete="current-password"
              class="input"
            />
          </div>

          <div class="field">
            <Label for="new-pass" class="field-label">{{ locale.t.account.newPassword }}</Label>
            <input
              id="new-pass"
              v-model="newPassword"
              name="new_password"
              type="password"
              required
              minlength="8"
              maxlength="128"
              autocomplete="new-password"
              class="input"
            />
          </div>

          <p v-if="passError" class="inline-status-error" role="alert">{{ passError }}</p>
          <p v-if="passMessage" class="inline-status-success" aria-live="polite">
            <Check :size="15" aria-hidden="true" />
            <span>{{ passMessage }}</span>
          </p>

          <div>
            <button type="submit" :disabled="savingPass" class="btn btn-secondary">
              {{
                savingPass ? locale.t.account.updatingPassword : locale.t.account.updatePassword
              }}
            </button>
          </div>
        </form>
      </section>
    </div>

    <section class="card">
      <div class="card-head">
        <h2 class="card-title-row tabular-nums">
          <ShieldCheck :size="18" aria-hidden="true" />
          <span>{{ locale.t.account.connectedAppsTitle(connectedApps.length) }}</span>
        </h2>
      </div>

      <p class="card-description">
        {{ locale.t.account.connectedAppsDescPrefix }}
        <code class="code-chip" translate="no">/oauth/revoke</code>).
      </p>

      <p v-if="appsError" class="inline-status-error" role="alert" style="margin-bottom: 12px">
        {{ appsError }}
      </p>

      <div v-if="connectedApps.length === 0" class="empty-state">
        {{ locale.t.account.connectedAppsEmpty }}
      </div>

      <div v-else class="list-rows">
        <div v-for="app in connectedApps" :key="app.client_id" class="list-row">
          <div class="row-main">
            <div class="row-title-group">
              <span class="row-title">{{ app.name }}</span>
              <code class="code-chip" translate="no">{{ app.client_id }}</code>
              <span v-if="app.active_refresh_tokens > 0" class="badge badge-neutral tabular-nums">
                {{ locale.t.account.refreshTokensCount(app.active_refresh_tokens) }}
              </span>
            </div>

            <div class="tag-list">
              <span v-for="scope in app.scopes" :key="scope" class="badge badge-neutral">
                {{ locale.t.scopesShort[scope] || scope }}
              </span>
            </div>

            <div class="row-meta tabular-nums">
              {{ locale.t.account.lastAccess(formatDate(app.connected_at)) }}
            </div>
          </div>

          <div class="row-actions">
            <button
              type="button"
              class="btn btn-danger-outline btn-sm"
              @click="appPendingRevoke = app"
            >
              <Link2Off :size="14" aria-hidden="true" />
              <span>{{ locale.t.account.revokeAccess }}</span>
            </button>
          </div>
        </div>
      </div>
    </section>

    <section class="card">
      <div class="card-head">
        <h2 class="card-title-row tabular-nums">
          <Monitor :size="18" aria-hidden="true" />
          <span>{{ locale.t.account.sessionsTitle(sessions.length) }}</span>
        </h2>
      </div>

      <div class="list-rows">
        <div v-for="session in sessions" :key="session.id" class="list-row">
          <div class="row-main">
            <div class="row-title-group">
              <span class="user-agent-text">
                {{ session.user_agent || locale.t.common.unknownDevice }}
              </span>
              <span v-if="session.is_current" class="badge badge-success">{{
                locale.t.account.currentSession
              }}</span>
            </div>
            <div class="row-meta tabular-nums">
              {{
                locale.t.account.sessionMeta(
                  session.ip_address || "—",
                  formatDate(session.last_used_at),
                )
              }}
            </div>
          </div>

          <div class="row-actions">
            <button
              v-if="!session.is_current"
              type="button"
              class="btn btn-danger-outline btn-sm"
              @click="revokeSession(session.id)"
            >
              <Trash2 :size="14" aria-hidden="true" />
              <span>{{ locale.t.account.terminateSession }}</span>
            </button>
          </div>
        </div>
      </div>
    </section>

    <DialogRoot
      :open="appPendingRevoke !== null"
      @update:open="(open) => { if (!open) appPendingRevoke = null; }"
    >
      <DialogPortal>
        <DialogOverlay class="dialog-overlay" />
        <DialogContent class="dialog-content dialog-content-sm">
          <div class="dialog-head">
            <div>
              <DialogTitle class="dialog-title">{{
                locale.t.account.revokeDialogTitle
              }}</DialogTitle>
              <DialogDescription class="dialog-description">
                {{ locale.t.account.revokeDialogPrefix }}
                <strong>{{
                  locale.locale === "ru"
                    ? `«${appPendingRevoke?.name ?? ""}»`
                    : `“${appPendingRevoke?.name ?? ""}”`
                }}</strong>
                {{ locale.t.account.revokeDialogSuffix }}
              </DialogDescription>
            </div>
            <DialogClose class="btn-icon btn-icon-plain" :aria-label="locale.t.common.close">
              <X :size="16" aria-hidden="true" />
            </DialogClose>
          </div>

          <div class="dialog-footer">
            <DialogClose class="btn btn-secondary btn-sm">{{
              locale.t.common.cancel
            }}</DialogClose>
            <button type="button" class="btn btn-danger btn-sm" @click="confirmRevokeApp">
              {{ locale.t.account.revokeDialogConfirm }}
            </button>
          </div>
        </DialogContent>
      </DialogPortal>
    </DialogRoot>
  </div>
</template>
