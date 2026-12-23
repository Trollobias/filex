<script setup lang="ts">
// Admin Permissions — global overview of every per-file/folder RBAC grant: who has
// what level, on which path, in which storage — a person, or a group (every
// member of it). Admin can create grants via POST /api/files/permissions or revoke
// any grant. A grant on something in the trash is listed where the item came from,
// marked and linked (GrantPlace, #403).
import { computed, inject, onMounted, ref, watch } from 'vue';
import { useI18n } from 'vue-i18n';
import { RouterLink, routerKey } from 'vue-router';
import { Folder, FolderUp, Plus, ShieldAlert, ShieldCheck, X } from 'lucide-vue-next';

import { AdminGrantsApi, type AdminGrant } from '@/api/grants';
import { api, extractError } from '@/api/client';
import { StorageAccessApi, accessKey, levelFor, type AccessCandidate, type AccessLevel } from '@/api/storageAccess';
import { grantPlace, isWholeStorage } from '@/lib/grantPlace';
import { useAuthStore } from '@/stores/auth';
import { useStoragesStore } from '@/stores/storages';
import { useToastStore } from '@/stores/toast';
import Badge from '@/components/ui/Badge.vue';
import GrantPlace from '@/components/GrantPlace.vue';
import Button from '@/components/ui/Button.vue';
import Input from '@/components/ui/Input.vue';
import Modal from '@/components/ui/Modal.vue';
import {
  ChoiceButtons,
  ChoiceSelect,
  DataTable,
  personName,
  type ChoiceOption,
  type ContextAction,
  type DataColumn,
} from '@brftech/filex-core';

const { t } = useI18n();
const auth = useAuthStore();
const storagesStore = useStoragesStore();
const toast = useToastStore();
const router = inject(routerKey, null);
const hasExplore = computed(() => Boolean(router && router.resolve('/explore').matched.length > 0));

const lacksCapability = computed(() => auth.user !== null && !auth.isAdmin && !auth.can('share.users'));

/** A person's grant and a group's have separate id spaces, so a row is keyed
 *  by both. */
type Row = AdminGrant & { row_key: string };
const grants = ref<Row[]>([]);
const loading = ref(true);
const q = ref('');

async function load() {
  loading.value = true;
  try {
    grants.value = (await AdminGrantsApi.list()).map((g) => ({ ...g, row_key: `${g.kind === 'group' ? 'g' : 'u'}${g.id}` }));
  } catch (e) {
    toast.error(extractError(e, t('errors.generic')));
  } finally {
    loading.value = false;
  }
}
onMounted(load);

const filtered = computed(() => {
  const term = q.value.trim().toLowerCase();
  const rows = !term
    ? [...grants.value]
    : grants.value.filter(
        (g) =>
          (g.user_email ?? '').toLowerCase().includes(term) ||
          (g.user_name ?? '').toLowerCase().includes(term) ||
          (g.group_name ?? '').toLowerCase().includes(term) ||
          g.path.toLowerCase().includes(term) ||
          (isWholeStorage(g) && t('grants.wholeStorage').toLowerCase().includes(term)) ||
          (g.in_trash === true && t('grants.inTrash').toLowerCase().includes(term)) ||
          g.storage_name.toLowerCase().includes(term) ||
          g.level.includes(term),
      );
  return rows.sort((a, b) => userOf(a).localeCompare(userOf(b)));
});

function userOf(g: AdminGrant): string {
  if (g.kind === 'group') return g.group_name || `#${g.group_id}`;
  return personName({ name: g.user_name, email: g.user_email }) || `#${g.user_id}`;
}

/** owner → editor → viewer, so "Level ↑" reads from the most to the least. */
const LEVEL_RANK: Record<string, number> = { owner: 0, editor: 1, viewer: 2 };

const columns = computed<DataColumn<AdminGrant>[]>(() => [
  { id: 'user', label: t('grants.user'), sortable: true, width: 220, sortValue: userOf },
  { id: 'storage_name', label: t('grants.storage'), sortable: true, width: 150 },
  {
    id: 'path',
    label: t('grants.path'),
    sortable: true,
    width: 260,
    sortValue: (g) => (isWholeStorage(g) ? '' : g.path_prefix),
  },
  {
    id: 'level',
    label: t('grants.level'),
    sortable: true,
    width: 110,
    sortValue: (g) => LEVEL_RANK[g.level] ?? 9,
  },
]);

function levelTone(l: string): 'rose' | 'amber' | 'zinc' {
  if (l === 'owner') return 'rose';
  if (l === 'editor') return 'amber';
  return 'zinc';
}

async function revoke(g: AdminGrant) {
  const ask = g.in_trash ? 'grants.revokeTrashConfirm' : 'grants.revokeConfirm';
  if (!confirm(t(ask, { email: userOf(g), path: grantPlace(g, t) }))) return;
  try {
    await AdminGrantsApi.remove(g.id, g.kind);
    grants.value = grants.value.filter((x) => !(x.id === g.id && x.kind === g.kind));
    toast.success(t('grants.revokedOk'));
  } catch (e) {
    toast.error(extractError(e, t('errors.generic')));
  }
}

function rowActions(): ContextAction[] {
  return [{ key: 'revoke', label: t('grants.revoke'), icon: 'delete', danger: true }];
}

function onRowAction(key: string, row: AdminGrant) {
  if (key === 'revoke') void revoke(row);
}

/* ── Grant access modal (backed by POST /api/files/permissions) ─────────── */
const showAddModal = ref(false);
const selectedStorageName = ref('');
const modalPath = ref('');
const modalLevel = ref<AccessLevel>('viewer');
const modalCandidate = ref<AccessCandidate | null>(null);
const modalBusy = ref(false);
const modalError = ref('');

const personQuery = ref('');
const personFound = ref<AccessCandidate[]>([]);
const personAsked = ref<string | null>(null);
const personSearchError = ref('');

const dirEntries = ref<Array<{ name: string; rel: string }>>([]);
const dirLoading = ref(false);
const dirError = ref('');

const storageOptions = computed<ChoiceOption[]>(() =>
  storagesStore.items.map((s) => ({
    value: s.name,
    label: s.rbac_enabled ? s.name : `${s.name} (RBAC off)`,
  })),
);

const selectedStorage = computed(() =>
  storagesStore.items.find((s) => s.name === selectedStorageName.value) ?? null,
);

const levelChoices = computed<ChoiceOption[]>(() =>
  (['viewer', 'editor', 'owner'] as const).map((v) => ({
    value: v,
    label: t(`groups.level.${v}`),
    help: t(`storages.access.levelHelp.${v}`),
  })),
);

function cleanRelPath(raw: string): string {
  return raw.trim().replace(/^\/+/, '').replace(/\/+$/, '');
}

async function openAddModal() {
  if (lacksCapability.value) return;
  modalError.value = '';
  modalPath.value = '';
  modalLevel.value = 'viewer';
  modalCandidate.value = null;
  personQuery.value = '';
  personFound.value = [];
  personAsked.value = null;
  personSearchError.value = '';
  dirEntries.value = [];
  dirError.value = '';
  showAddModal.value = true;

  if (!storagesStore.items.length) {
    await storagesStore.fetch();
  }
  if (!selectedStorageName.value && storagesStore.items.length) {
    selectedStorageName.value = storagesStore.items[0].name;
  }
  if (selectedStorageName.value) {
    void loadFolders(selectedStorageName.value, cleanRelPath(modalPath.value));
  }
}

async function loadFolders(storageName: string, rel: string) {
  if (!storageName) return;
  dirLoading.value = true;
  dirError.value = '';
  try {
    const qualified = `${storageName}://${rel}`;
    const { data } = await api.get<{
      files?: Array<{ path?: string; basename?: string; relativePath?: string; type?: string }>;
    }>('/files/manager', {
      params: { action: 'subfolders', path: qualified },
    });
    const list = Array.isArray(data?.files) ? data.files : [];
    dirEntries.value = list
      .filter((f) => !f.type || f.type === 'dir')
      .map((f) => {
        const name = f.basename || (f.relativePath ?? f.path ?? '').split('/').filter(Boolean).pop() || '';
        const entryRel = f.relativePath
          ? cleanRelPath(f.relativePath)
          : rel
            ? `${rel}/${name}`
            : name;
        return { name, rel: entryRel };
      })
      .filter((e) => e.name);
  } catch (e) {
    dirEntries.value = [];
    dirError.value = t('grants.browseError', { error: extractError(e, t('errors.generic')) });
  } finally {
    dirLoading.value = false;
  }
}

watch(selectedStorageName, (name) => {
  if (showAddModal.value && name) {
    modalPath.value = '';
    void loadFolders(name, '');
  }
});

function browseInto(rel: string) {
  modalPath.value = rel;
  if (selectedStorageName.value) {
    void loadFolders(selectedStorageName.value, cleanRelPath(rel));
  }
}

function browseUp() {
  const cur = cleanRelPath(modalPath.value);
  if (!cur) return;
  const idx = cur.lastIndexOf('/');
  const parent = idx === -1 ? '' : cur.slice(0, idx);
  browseInto(parent);
}

let personTimer: ReturnType<typeof setTimeout> | undefined;
function onPersonFocus() {
  if (!personQuery.value.trim() && personAsked.value === null) {
    void searchPeople('');
  }
}
function onPersonInput(val: string | number | null) {
  const term = String(val ?? '').trim();
  personSearchError.value = '';
  if (personTimer) clearTimeout(personTimer);
  personTimer = setTimeout(() => void searchPeople(term), term ? 180 : 0);
}
async function searchPeople(term: string) {
  personSearchError.value = '';
  try {
    const res = await StorageAccessApi.search(term);
    if (personQuery.value.trim() !== term) return;
    personFound.value = res;
    personAsked.value = term;
  } catch (e) {
    if (personQuery.value.trim() !== term) return;
    personSearchError.value = extractError(e, t('storages.access.searchFailed'));
    personFound.value = [];
    personAsked.value = null;
  }
}
function pickCandidate(c: AccessCandidate) {
  modalCandidate.value = c;
  personQuery.value = '';
  personFound.value = [];
  personAsked.value = null;
}

async function enableSelectedRbac() {
  if (!selectedStorage.value) return;
  modalBusy.value = true;
  modalError.value = '';
  try {
    await storagesStore.update(selectedStorage.value.id, { rbac_enabled: true });
    toast.success(t('storages.access.enabledOk'));
  } catch (e) {
    modalError.value = extractError(e, t('errors.generic'));
  } finally {
    modalBusy.value = false;
  }
}

const canSubmitGrant = computed(
  () =>
    !modalBusy.value &&
    Boolean(selectedStorage.value) &&
    selectedStorage.value?.rbac_enabled === true &&
    Boolean(modalCandidate.value),
);

async function submitGrant() {
  if (!selectedStorage.value || !modalCandidate.value) return;
  if (
    modalCandidate.value.kind === 'group' &&
    modalLevel.value === 'owner' &&
    !confirm(t('storages.access.groupOwnerConfirm', { name: modalCandidate.value.name }))
  ) {
    return;
  }
  modalBusy.value = true;
  modalError.value = '';
  try {
    const rel = cleanRelPath(modalPath.value);
    const qualifiedPath = `${selectedStorage.value.name}://${rel}`;
    await api.post('/files/permissions', {
      path: qualifiedPath,
      ...(modalCandidate.value.kind === 'group'
        ? { group_id: modalCandidate.value.id }
        : { user_id: modalCandidate.value.id }),
      level: levelFor(modalCandidate.value, modalLevel.value),
    });
    showAddModal.value = false;
    toast.success(t('grants.grantedOk'));
    await load();
  } catch (e) {
    const msg = extractError(e, t('errors.generic'));
    modalError.value = msg;
    toast.error(msg);
  } finally {
    modalBusy.value = false;
  }
}
</script>

<template>
  <div class="space-y-4">
    <div class="flex items-center justify-between gap-3 flex-wrap">
      <div>
        <h1 class="text-xl font-semibold flex items-center gap-2">
          <ShieldCheck class="h-5 w-5" /> {{ t('grants.title') }}
        </h1>
        <p class="text-sm text-zinc-500 dark:text-zinc-400">{{ t('grants.subtitle') }}</p>
      </div>
      <Button
        size="sm"
        :disabled="lacksCapability"
        :aria-disabled="lacksCapability ? 'true' : undefined"
        :class="{ 'opacity-60 cursor-not-allowed': lacksCapability }"
        :title="lacksCapability ? t('grants.addModalNoPermission') : undefined"
        data-testid="grants-add-button"
        @click="openAddModal"
      >
        <Plus class="h-4 w-4" /> {{ t('grants.addButton') }}
      </Button>
    </div>

    <div
      v-if="lacksCapability"
      class="flex items-start gap-2 rounded-md border border-amber-300 bg-amber-50 px-3 py-2.5 text-xs text-amber-800 dark:border-amber-500/30 dark:bg-amber-500/10 dark:text-amber-300"
      data-testid="grants-no-permission-notice"
    >
      <ShieldAlert class="mt-0.5 h-4 w-4 shrink-0" />
      <span>{{ t('grants.addModalNoPermission') }}</span>
    </div>

    <DataTable
      table-id="admin.grants"
      :columns="columns"
      :rows="filtered"
      :loading="loading"
      :empty="t('grants.empty')"
      row-key="row_key"
      :row-actions="() => rowActions()"
      :row-actions-test-id="(row: Row) => `grant-actions-${row.row_key}`"
      @row-action="(key: string, row: AdminGrant) => onRowAction(key, row)"
    >
      <template #toolbar>
        <Input v-model="q" type="search" :placeholder="t('grants.search')" size="sm" class="w-64 max-w-full" />
      </template>

      <template #cell-user="{ row }">
        <div>
          {{ userOf(row as AdminGrant) }}
          <Badge v-if="(row as AdminGrant).kind === 'group'" size="xs" tone="brand">{{ t('grants.group') }}</Badge>
          <span v-else-if="(row as AdminGrant).user_name && (row as AdminGrant).user_email" class="tbl-sub">{{ (row as AdminGrant).user_email }}</span>
        </div>
      </template>

      <template #cell-storage_name="{ row }">
        <RouterLink
          v-if="hasExplore && (row as AdminGrant).storage_name"
          :to="{ path: '/explore', query: { storage: (row as AdminGrant).storage_name } }"
          class="hover:underline text-brand-600 dark:text-brand-400"
          data-testid="grant-storage-link"
        >
          {{ (row as AdminGrant).storage_name }}
        </RouterLink>
        <span v-else>{{ (row as AdminGrant).storage_name }}</span>
      </template>

      <!-- #117 — a grant on the storage root is the whole storage: said in
           words, never as "/"; #403 — one on something in the trash, where
           it came from, marked and linked (components/GrantPlace.vue) -->
      <template #cell-path="{ row }">
        <GrantPlace :grant="row as AdminGrant" dir-mark />
      </template>

      <template #cell-level="{ row }">
        <Badge :tone="levelTone((row as AdminGrant).level)">{{ (row as AdminGrant).level }}</Badge>
      </template>
    </DataTable>

    <div
      v-if="!loading && grants.length === 0"
      class="rounded-md border border-zinc-200 bg-zinc-50 px-3 py-2.5 text-xs text-zinc-600 dark:border-zinc-800 dark:bg-zinc-900/50 dark:text-zinc-400"
      data-testid="grants-empty-guidance"
    >
      {{ t('grants.emptyHint') }}
    </div>

    <Modal v-model="showAddModal" :title="t('grants.addModalTitle')" size="lg">
      <div class="space-y-4" data-testid="grants-add-modal">
        <div v-if="modalError" class="rounded-md border border-rose-300 bg-rose-50 px-3 py-2 text-xs text-rose-800 dark:border-rose-500/30 dark:bg-rose-500/10 dark:text-rose-300" data-testid="grants-modal-error">
          {{ modalError }}
        </div>

        <div class="space-y-1">
          <label class="label-base">{{ t('grants.storageLabel') }}</label>
          <p v-if="!storagesStore.items.length" class="text-xs text-zinc-500" data-testid="grants-modal-no-storages">
            {{ t('grants.noStorages') }}
          </p>
          <ChoiceSelect
            v-else
            :model-value="selectedStorageName"
            :options="storageOptions"
            size="sm"
            :aria-label="t('grants.storageLabel')"
            testid="grants-modal-storage"
            @update:model-value="(v) => (selectedStorageName = String(v))"
          />
        </div>

        <div
          v-if="selectedStorage && !selectedStorage.rbac_enabled"
          class="flex flex-wrap items-center justify-between gap-2 rounded-md border border-amber-300 bg-amber-50 px-3 py-2 text-xs text-amber-800 dark:border-amber-500/30 dark:bg-amber-500/10 dark:text-amber-300"
          data-testid="grants-modal-rbac-off"
        >
          <span>{{ t('grants.rbacOffWarning') }}</span>
          <Button size="xs" :loading="modalBusy" data-testid="grants-modal-enable-rbac" @click="enableSelectedRbac">
            {{ t('grants.enableRbac') }}
          </Button>
        </div>

        <div class="space-y-1.5">
          <label class="label-base">{{ t('grants.pathLabel') }}</label>
          <div class="flex items-center gap-2">
            <Input
              v-model="modalPath"
              size="sm"
              class="flex-1"
              monospace
              :placeholder="t('grants.pathPlaceholder')"
              data-testid="grants-modal-path"
            />
            <Button
              variant="outline"
              size="sm"
              :disabled="!cleanRelPath(modalPath) || dirLoading"
              data-testid="grants-modal-browse-up"
              @click="browseUp"
            >
              <FolderUp class="h-3.5 w-3.5" /> {{ t('grants.browseUp') }}
            </Button>
          </div>
          <div class="rounded-md border border-zinc-200 bg-zinc-50 p-2 text-xs dark:border-zinc-800 dark:bg-zinc-900/50" data-testid="grants-modal-browser">
            <p v-if="dirLoading" class="text-zinc-500">{{ t('common.loading') }}</p>
            <p v-else-if="dirError" class="text-rose-600 dark:text-rose-400">{{ dirError }}</p>
            <div v-else-if="dirEntries.length" class="flex flex-wrap gap-1.5">
              <button
                v-for="d in dirEntries"
                :key="d.rel"
                type="button"
                class="inline-flex items-center gap-1 rounded border border-zinc-200 bg-white px-2 py-1 text-xs hover:bg-zinc-100 dark:border-zinc-700 dark:bg-zinc-800 dark:hover:bg-zinc-700"
                :data-testid="`grants-modal-dir-${d.name}`"
                @click="browseInto(d.rel)"
              >
                <Folder class="h-3.5 w-3.5 text-amber-500" />
                <span>{{ d.name }}</span>
              </button>
            </div>
            <p v-else class="text-zinc-500">{{ t('grants.browseEmpty') }}</p>
          </div>
        </div>

        <div class="space-y-1.5">
          <label class="label-base">{{ t('grants.personLabel') }}</label>
          <div
            v-if="modalCandidate"
            class="inline-flex items-center gap-2 rounded-full border border-zinc-200 bg-zinc-50 px-3 py-1 text-xs dark:border-zinc-700 dark:bg-zinc-800"
            data-testid="grants-modal-selected-person"
          >
            <span class="font-medium">{{ modalCandidate.name }}</span>
            <Badge v-if="modalCandidate.kind === 'group'" size="xs" tone="brand">{{ t('grants.group') }}</Badge>
            <span v-else-if="modalCandidate.detail" class="text-zinc-500">{{ modalCandidate.detail }}</span>
            <button type="button" class="rounded p-0.5 hover:bg-zinc-200 dark:hover:bg-zinc-700" @click="modalCandidate = null">
              <X class="h-3 w-3" />
            </button>
          </div>
          <div v-else class="relative">
            <Input
              v-model="personQuery"
              type="search"
              size="sm"
              :placeholder="t('storages.access.search')"
              data-testid="grants-modal-person-search"
              @focus="onPersonFocus"
              @update:model-value="onPersonInput"
            />
            <ul v-if="personFound.length" class="row-box absolute z-20 mt-1 max-h-48 w-full overflow-auto rounded-lg shadow-lg">
              <li v-for="c in personFound" :key="accessKey(c.kind, c.id)">
                <button
                  type="button"
                  class="flex w-full items-center gap-2 px-3 py-2 text-start text-sm hover:bg-[var(--fe-bg-hover)]"
                  :data-testid="`grants-modal-person-option-${accessKey(c.kind, c.id)}`"
                  @click="pickCandidate(c)"
                >
                  <span class="truncate">{{ c.name }}</span>
                  <Badge v-if="c.kind === 'group'" size="xs" tone="brand">{{ t('grants.group') }}</Badge>
                  <span v-if="c.detail" class="truncate text-xs text-zinc-500"><bdi>{{ c.detail }}</bdi></span>
                </button>
              </li>
            </ul>
            <p v-else-if="personSearchError" class="mt-1 text-xs text-rose-600 dark:text-rose-400">
              {{ personSearchError }}
            </p>
            <p v-else-if="personAsked !== null && personAsked === personQuery.trim()" class="mt-1 text-xs text-zinc-500">
              {{ t('storages.access.noMatch') }}
            </p>
          </div>
        </div>

        <div class="space-y-1.5">
          <label class="label-base" data-testid="grants-modal-role-label">{{ t('grants.roleLabel') }}</label>
          <ChoiceButtons
            :options="levelChoices"
            :model-value="modalLevel"
            segmented
            :aria-label="t('grants.roleLabel')"
            testid="grants-modal-level"
            testid-prefix="grants-modal-level"
            @update:model-value="(v: string | string[]) => (modalLevel = v as AccessLevel)"
          />
        </div>
      </div>

      <template #footer>
        <Button variant="ghost" :disabled="modalBusy" @click="showAddModal = false">{{ t('common.cancel') }}</Button>
        <Button
          :loading="modalBusy"
          :disabled="!canSubmitGrant"
          :aria-disabled="!canSubmitGrant ? 'true' : undefined"
          data-testid="grants-modal-submit"
          @click="submitGrant"
        >
          {{ t('grants.submit') }}
        </Button>
      </template>
    </Modal>
  </div>
</template>
