<script setup lang="ts">
import {
  AlertCircle,
  Check,
  Copy,
  KeyRound,
  LayoutGrid,
  Plus,
  RefreshCw,
  Shield,
  Trash2,
  Users,
  X,
} from "lucide-vue-next";
import {
  DialogClose,
  DialogContent,
  DialogDescription,
  DialogOverlay,
  DialogPortal,
  DialogRoot,
  DialogTitle,
  Label,
  SwitchRoot,
  SwitchThumb,
  TabsContent,
  TabsList,
  TabsRoot,
  TabsTrigger,
} from "reka-ui";
import { onMounted, ref } from "vue";

import { ApiError, apiRequest } from "@/api/client";
import { useAuthStore } from "@/stores/auth";
import { useLocaleStore } from "@/stores/locale";
import { useToastStore } from "@/stores/toast";
import type { OAuthClient, OAuthClientCreated, User } from "@/types";

const auth = useAuthStore();
const locale = useLocaleStore();
const toast = useToastStore();

const tab = ref<"clients" | "users">("clients");
const clients = ref<OAuthClient[]>([]);
const users = ref<User[]>([]);
const errorMessage = ref("");

const createDialogOpen = ref(false);
const createError = ref("");
const clientPendingDelete = ref<OAuthClient | null>(null);
const revealedSecret = ref<{ name: string; client_id: string; client_secret: string } | null>(null);
const copiedField = ref<string | null>(null);

const form = ref({
  name: "",
  client_id: "",
  description: "",
  redirect_uris: "",
  is_confidential: true,
  is_trusted: false,
});
const submitting = ref(false);

async function loadClients() {
  clients.value = await apiRequest<OAuthClient[]>("/api/v1/clients");
}

async function loadUsers() {
  users.value = await apiRequest<User[]>("/api/v1/admin/users");
}

onMounted(async () => {
  await Promise.all([loadClients(), loadUsers()]);
});

async function copyText(key: string, value: string, label: string) {
  await navigator.clipboard.writeText(value);
  copiedField.value = key;
  toast.show(locale.t.admin.copiedToast(label));
  setTimeout(() => {
    if (copiedField.value === key) copiedField.value = null;
  }, 1800);
}

function splitLines(text: string): string[] {
  return text
    .split(/\r?\n/)
    .map((line) => line.trim())
    .filter(Boolean);
}

function openCreateDialog() {
  createError.value = "";
  createDialogOpen.value = true;
}

async function createClient() {
  createError.value = "";
  errorMessage.value = "";
  submitting.value = true;
  try {
    const created = await apiRequest<OAuthClientCreated>("/api/v1/clients", {
      method: "POST",
      body: JSON.stringify({
        name: form.value.name.trim(),
        client_id: form.value.client_id.trim() || null,
        description: form.value.description.trim(),
        redirect_uris: splitLines(form.value.redirect_uris),
        is_confidential: form.value.is_confidential,
        is_trusted: form.value.is_trusted,
      }),
    });
    if (created.client_secret) {
      revealedSecret.value = {
        name: created.name,
        client_id: created.client_id,
        client_secret: created.client_secret,
      };
    }
    createDialogOpen.value = false;
    form.value = {
      name: "",
      client_id: "",
      description: "",
      redirect_uris: "",
      is_confidential: true,
      is_trusted: false,
    };
    await loadClients();
    toast.show(locale.t.admin.clientCreatedToast(created.name), { variant: "success" });
  } catch (err) {
    createError.value = err instanceof ApiError ? err.message : locale.t.admin.clientCreateError;
  } finally {
    submitting.value = false;
  }
}

async function rotateSecret(client: OAuthClient) {
  errorMessage.value = "";
  try {
    const updated = await apiRequest<OAuthClientCreated>(
      `/api/v1/clients/${client.id}/rotate-secret`,
      { method: "POST" },
    );
    if (updated.client_secret) {
      revealedSecret.value = {
        name: updated.name,
        client_id: updated.client_id,
        client_secret: updated.client_secret,
      };
    }
    toast.show(locale.t.admin.secretRotatedToast, {
      description: locale.t.admin.secretRotatedDesc,
      variant: "success",
    });
  } catch (err) {
    errorMessage.value = err instanceof ApiError ? err.message : locale.t.admin.secretRotateError;
  }
}

async function toggleClientField(client: OAuthClient, field: "is_trusted" | "is_active") {
  errorMessage.value = "";
  try {
    await apiRequest<OAuthClient>(`/api/v1/clients/${client.id}`, {
      method: "PATCH",
      body: JSON.stringify({ [field]: !client[field] }),
    });
    await loadClients();
  } catch (err) {
    errorMessage.value = err instanceof ApiError ? err.message : locale.t.admin.clientUpdateError;
  }
}

async function confirmDeleteClient() {
  if (!clientPendingDelete.value) return;
  const target = clientPendingDelete.value;
  errorMessage.value = "";
  try {
    await apiRequest<void>(`/api/v1/clients/${target.id}`, { method: "DELETE" });
    if (revealedSecret.value?.client_id === target.client_id) {
      revealedSecret.value = null;
    }
    clientPendingDelete.value = null;
    await loadClients();
    toast.show(locale.t.admin.clientDeletedToast(target.name));
  } catch (err) {
    errorMessage.value = err instanceof ApiError ? err.message : locale.t.admin.clientDeleteError;
    clientPendingDelete.value = null;
  }
}

async function toggleUserField(user: User, field: "is_active" | "is_admin") {
  errorMessage.value = "";
  try {
    await apiRequest<User>(`/api/v1/admin/users/${user.id}`, {
      method: "PATCH",
      body: JSON.stringify({ [field]: !user[field] }),
    });
    await loadUsers();
    toast.show(locale.t.admin.userUpdatedToast(user.login), { variant: "success" });
  } catch (err) {
    errorMessage.value = err instanceof ApiError ? err.message : locale.t.admin.userUpdateError;
  }
}
</script>

<template>
  <div class="page">
    <div class="page-header">
      <div>
        <h1 class="page-title">{{ locale.t.admin.title }}</h1>
        <p class="page-subtitle">{{ locale.t.admin.subtitle }}</p>
      </div>

      <button
        v-if="tab === 'clients'"
        type="button"
        class="btn btn-primary"
        @click="openCreateDialog"
      >
        <Plus :size="16" aria-hidden="true" />
        <span>{{ locale.t.admin.newClientBtn }}</span>
      </button>
    </div>

    <div v-if="errorMessage" class="alert alert-danger" role="alert">
      <AlertCircle :size="16" aria-hidden="true" style="flex-shrink: 0; margin-top: 2px" />
      <span>{{ errorMessage }}</span>
    </div>

    <TabsRoot v-model="tab">
      <TabsList class="tabs-list" :aria-label="locale.t.admin.tabsAria">
        <TabsTrigger value="clients" class="tabs-trigger tabular-nums">
          <LayoutGrid :size="15" aria-hidden="true" />
          <span>{{ locale.t.admin.clientsTab(clients.length) }}</span>
        </TabsTrigger>
        <TabsTrigger value="users" class="tabs-trigger tabular-nums">
          <Users :size="15" aria-hidden="true" />
          <span>{{ locale.t.admin.usersTab(users.length) }}</span>
        </TabsTrigger>
      </TabsList>

      <TabsContent value="clients" class="client-stack">
        <div v-if="revealedSecret" class="card card-compact card-warning" role="status">
          <div class="card-head" style="margin-bottom: 4px">
            <div class="card-title-row" style="color: var(--warning-ink)">
              <KeyRound :size="16" aria-hidden="true" />
              <span>{{ locale.t.admin.secretBannerTitle(revealedSecret.name) }}</span>
            </div>
            <button
              type="button"
              class="btn-icon btn-icon-plain"
              :aria-label="locale.t.admin.closeSecretBanner"
              style="color: var(--warning-ink)"
              @click="revealedSecret = null"
            >
              <X :size="16" aria-hidden="true" />
            </button>
          </div>

          <p style="font-size: 12.5px">
            <code translate="no">client_secret</code>
            {{ locale.t.admin.secretBannerDescMiddle }}
            <code translate="no">.env</code>
            {{ locale.t.admin.secretBannerDescSuffix }}
          </p>

          <div class="secret-grid">
            <div class="secret-box">
              <div class="secret-box-label" translate="no">client_id</div>
              <div class="secret-box-row">
                <code class="secret-value" translate="no">{{ revealedSecret.client_id }}</code>
                <button
                  type="button"
                  class="btn-icon btn-icon-plain"
                  :aria-label="locale.t.admin.copyClientId"
                  @click="copyText('secret-id', revealedSecret.client_id, 'client_id')"
                >
                  <Check v-if="copiedField === 'secret-id'" :size="15" aria-hidden="true" />
                  <Copy v-else :size="15" aria-hidden="true" />
                </button>
              </div>
            </div>

            <div class="secret-box">
              <div class="secret-box-label" translate="no">client_secret</div>
              <div class="secret-box-row">
                <code class="secret-value" translate="no">{{ revealedSecret.client_secret }}</code>
                <button
                  type="button"
                  class="btn-icon btn-icon-plain"
                  :aria-label="locale.t.admin.copyClientSecret"
                  @click="copyText('secret-val', revealedSecret.client_secret, 'client_secret')"
                >
                  <Check v-if="copiedField === 'secret-val'" :size="15" aria-hidden="true" />
                  <Copy v-else :size="15" aria-hidden="true" />
                </button>
              </div>
            </div>
          </div>
        </div>

        <div v-if="clients.length === 0" class="empty-state">
          {{ locale.t.admin.emptyClients }}
        </div>

        <article v-for="client in clients" :key="client.id" class="card card-compact">
          <div class="list-row" style="padding: 0">
            <div class="row-main">
              <div class="row-title-group">
                <h2 class="row-title" style="font-size: 16px">{{ client.name }}</h2>
                <span class="badge badge-neutral">
                  {{
                    client.is_confidential
                      ? locale.t.common.confidential
                      : locale.t.common.publicPkce
                  }}
                </span>
                <span v-if="client.is_trusted" class="badge badge-success">{{
                  locale.t.common.trustedSso
                }}</span>
                <span v-if="!client.is_active" class="badge badge-danger">{{
                  locale.t.common.disabled
                }}</span>
              </div>

              <div class="client-id-row">
                <span translate="no">client_id:</span>
                <code class="code-chip" translate="no">{{ client.client_id }}</code>
                <button
                  type="button"
                  class="btn-icon btn-icon-plain"
                  :aria-label="locale.t.admin.copyClientId"
                  @click="copyText(client.id, client.client_id, 'client_id')"
                >
                  <Check v-if="copiedField === client.id" :size="14" aria-hidden="true" />
                  <Copy v-else :size="14" aria-hidden="true" />
                </button>
              </div>

              <div class="client-uris">
                <span>{{ locale.t.admin.redirectUrisLabel }}</span>
                <div class="tag-list">
                  <code
                    v-for="uri in client.redirect_uris"
                    :key="uri"
                    class="code-chip"
                    translate="no"
                  >
                    {{ uri }}
                  </code>
                </div>
              </div>
            </div>

            <div class="row-actions">
              <button
                type="button"
                class="btn btn-secondary btn-sm"
                @click="toggleClientField(client, 'is_trusted')"
              >
                {{
                  client.is_trusted ? locale.t.admin.enableConsent : locale.t.admin.makeTrusted
                }}
              </button>
              <button
                type="button"
                class="btn btn-secondary btn-sm"
                @click="toggleClientField(client, 'is_active')"
              >
                {{
                  client.is_active ? locale.t.admin.disableClient : locale.t.admin.enableClient
                }}
              </button>
              <button
                v-if="client.is_confidential"
                type="button"
                class="btn btn-warning-outline btn-sm"
                @click="rotateSecret(client)"
              >
                <RefreshCw :size="14" aria-hidden="true" />
                <span>{{ locale.t.admin.newSecret }}</span>
              </button>
              <button
                type="button"
                class="btn btn-danger-outline btn-sm"
                @click="clientPendingDelete = client"
              >
                <Trash2 :size="14" aria-hidden="true" />
                <span>{{ locale.t.admin.deleteClient }}</span>
              </button>
            </div>
          </div>
        </article>
      </TabsContent>

      <TabsContent value="users">
        <div class="card table-card">
          <div class="table-wrap">
            <table class="data-table">
              <thead>
                <tr>
                  <th scope="col">{{ locale.t.admin.tableLogin }}</th>
                  <th scope="col">{{ locale.t.admin.tableEmail }}</th>
                  <th scope="col">{{ locale.t.admin.tableRole }}</th>
                  <th scope="col">{{ locale.t.admin.tableStatus }}</th>
                  <th scope="col" class="table-actions">{{ locale.t.admin.tableActions }}</th>
                </tr>
              </thead>
              <tbody>
                <tr v-for="user in users" :key="user.id">
                  <td style="font-weight: 600" translate="no">{{ user.login }}</td>
                  <td class="text-secondary" translate="no">{{ user.email }}</td>
                  <td>
                    <span :class="['badge', user.is_admin ? 'badge-solid' : 'badge-neutral']">
                      <Shield v-if="user.is_admin" :size="12" aria-hidden="true" />
                      <span>{{
                        user.is_admin
                          ? locale.t.common.adminBadgeShort
                          : locale.t.common.userBadgeShort
                      }}</span>
                    </span>
                  </td>
                  <td>
                    <span :class="['badge', user.is_active ? 'badge-success' : 'badge-danger']">
                      {{ user.is_active ? locale.t.common.active : locale.t.common.blocked }}
                    </span>
                  </td>
                  <td class="table-actions">
                    <div v-if="user.id !== auth.user?.id" class="table-actions-inner">
                      <button
                        type="button"
                        class="btn btn-secondary btn-sm"
                        @click="toggleUserField(user, 'is_admin')"
                      >
                        {{
                          user.is_admin ? locale.t.admin.removeAdmin : locale.t.admin.makeAdmin
                        }}
                      </button>
                      <button
                        type="button"
                        class="btn btn-danger-outline btn-sm"
                        @click="toggleUserField(user, 'is_active')"
                      >
                        {{
                          user.is_active ? locale.t.admin.blockUser : locale.t.admin.unblockUser
                        }}
                      </button>
                    </div>
                    <span v-else class="text-muted" style="font-size: 12.5px">{{
                      locale.t.common.you
                    }}</span>
                  </td>
                </tr>
              </tbody>
            </table>
          </div>
        </div>
      </TabsContent>
    </TabsRoot>

    <!-- Create client dialog (Reka UI) -->
    <DialogRoot v-model:open="createDialogOpen">
      <DialogPortal>
        <DialogOverlay class="dialog-overlay" />
        <DialogContent class="dialog-content">
          <div class="dialog-head">
            <div>
              <DialogTitle class="dialog-title">{{
                locale.t.admin.createDialogTitle
              }}</DialogTitle>
              <DialogDescription class="dialog-description">
                {{ locale.t.admin.createDialogDesc }}
              </DialogDescription>
            </div>
            <DialogClose class="btn-icon btn-icon-plain" :aria-label="locale.t.common.closeWindow">
              <X :size="16" aria-hidden="true" />
            </DialogClose>
          </div>

          <form class="form-stack" @submit.prevent="createClient">
            <div v-if="createError" class="alert alert-danger" role="alert">
              <AlertCircle :size="16" aria-hidden="true" style="flex-shrink: 0; margin-top: 2px" />
              <span>{{ createError }}</span>
            </div>

            <div class="grid-2">
              <div class="field">
                <Label for="client-name" class="field-label">{{
                  locale.t.admin.siteNameLabel
                }}</Label>
                <input
                  id="client-name"
                  v-model="form.name"
                  name="name"
                  type="text"
                  autocomplete="off"
                  required
                  :placeholder="locale.t.admin.siteNamePlaceholder"
                  class="input"
                />
              </div>

              <div class="field">
                <Label for="client-id" class="field-label">{{
                  locale.t.admin.clientIdLabel
                }}</Label>
                <input
                  id="client-id"
                  v-model="form.client_id"
                  name="client_id"
                  type="text"
                  autocomplete="off"
                  spellcheck="false"
                  :placeholder="locale.t.admin.clientIdPlaceholder"
                  class="input"
                />
              </div>
            </div>

            <div class="field">
              <Label for="client-redirect-uris" class="field-label">
                {{ locale.t.admin.redirectUrisFieldLabel }}
              </Label>
              <textarea
                id="client-redirect-uris"
                v-model="form.redirect_uris"
                name="redirect_uris"
                autocomplete="off"
                spellcheck="false"
                required
                rows="3"
                :placeholder="locale.t.admin.redirectUrisPlaceholder"
                class="textarea"
              />
            </div>

            <div class="switch-row">
              <div class="switch-text">
                <Label for="switch-confidential" class="switch-title">
                  {{ locale.t.admin.confidentialTitle }}
                </Label>
                <span class="switch-desc">
                  {{ locale.t.admin.confidentialDescPrefix }}
                  <code translate="no">client_secret</code>
                  {{ locale.t.admin.confidentialDescSuffix }}
                </span>
              </div>
              <SwitchRoot
                id="switch-confidential"
                v-model="form.is_confidential"
                class="switch-root"
              >
                <SwitchThumb class="switch-thumb" />
              </SwitchRoot>
            </div>

            <div class="switch-row">
              <div class="switch-text">
                <Label for="switch-trusted" class="switch-title">
                  {{ locale.t.admin.trustedTitle }}
                </Label>
                <span class="switch-desc">{{ locale.t.admin.trustedDesc }}</span>
              </div>
              <SwitchRoot id="switch-trusted" v-model="form.is_trusted" class="switch-root">
                <SwitchThumb class="switch-thumb" />
              </SwitchRoot>
            </div>

            <div class="dialog-footer">
              <DialogClose class="btn btn-secondary">{{ locale.t.common.cancel }}</DialogClose>
              <button type="submit" :disabled="submitting" class="btn btn-primary">
                {{
                  submitting ? locale.t.admin.creatingSubmit : locale.t.admin.createSubmit
                }}
              </button>
            </div>
          </form>
        </DialogContent>
      </DialogPortal>
    </DialogRoot>

    <!-- Delete confirmation dialog (Reka UI) -->
    <DialogRoot
      :open="clientPendingDelete !== null"
      @update:open="(open) => { if (!open) clientPendingDelete = null; }"
    >
      <DialogPortal>
        <DialogOverlay class="dialog-overlay" />
        <DialogContent class="dialog-content dialog-content-sm">
          <div class="dialog-head">
            <div>
              <DialogTitle class="dialog-title">{{
                locale.t.admin.deleteDialogTitle
              }}</DialogTitle>
              <DialogDescription class="dialog-description">
                {{ locale.t.admin.deleteDialogPrefix }}
                <strong>{{
                  locale.locale === "ru"
                    ? `«${clientPendingDelete?.name ?? ""}»`
                    : `“${clientPendingDelete?.name ?? ""}”`
                }}</strong>{{ locale.t.admin.deleteDialogSuffix }}
              </DialogDescription>
            </div>
            <DialogClose class="btn-icon btn-icon-plain" :aria-label="locale.t.common.closeWindow">
              <X :size="16" aria-hidden="true" />
            </DialogClose>
          </div>

          <div class="dialog-footer">
            <DialogClose class="btn btn-secondary btn-sm">{{
              locale.t.common.cancel
            }}</DialogClose>
            <button type="button" class="btn btn-danger btn-sm" @click="confirmDeleteClient">
              {{ locale.t.admin.deleteClient }}
            </button>
          </div>
        </DialogContent>
      </DialogPortal>
    </DialogRoot>
  </div>
</template>
