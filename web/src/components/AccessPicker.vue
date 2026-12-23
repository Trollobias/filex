<script setup lang="ts">
/**
 * #117 — "who, at what level": the person-or-group search and the level
 * strip of a storage's Access section, and of the dialog that turns per-item
 * access on (where it collects the people who keep access before anything
 * changes). It only PICKS: what a pick does - give access now, or hold it
 * until per-item access is on - is the caller's.
 *
 * The level is three buttons side by side, each saying what it means
 * (core ChoiceButtons `segmented`, never a native select). A viewer account
 * is offered at viewer: the account role is the ceiling and the server
 * refuses more (api/storageAccess levelFor).
 */
import { computed, onBeforeUnmount, ref } from 'vue';
import { useI18n } from 'vue-i18n';
import { ChoiceButtons, type ChoiceOption } from '@brftech/filex-core';

import { extractError } from '@/api/client';
import { StorageAccessApi, accessKey, levelFor, type AccessCandidate, type AccessLevel } from '@/api/storageAccess';
import Badge from '@/components/ui/Badge.vue';
import Input from '@/components/ui/Input.vue';

const props = withDefaults(
  defineProps<{
    /** `data-testid` of the block; the search box, the strip and each
     *  suggestion are named under it. */
    testid: string;
    /** People and groups already there (`accessKey`), left out of the list. */
    exclude?: string[];
    disabled?: boolean;
    /** Detailed reason shown when the picker is disabled/blocked. */
    blocker?: string;
  }>(),
  { exclude: () => [], disabled: false, blocker: '' },
);
const emit = defineEmits<{ (e: 'pick', who: AccessCandidate, level: AccessLevel): void }>();

const { t } = useI18n();

const query = ref('');
const found = ref<AccessCandidate[]>([]);
const asked = ref<string | null>(null);
const searchError = ref('');
const level = ref<AccessLevel>('viewer');

const levelChoices = computed<ChoiceOption[]>(() =>
  (['viewer', 'editor', 'owner'] as const).map((v) => ({
    value: v,
    label: t(`groups.level.${v}`),
    help: t(`storages.access.levelHelp.${v}`),
  })),
);

const shown = computed(() => found.value.filter((c) => !props.exclude.includes(accessKey(c.kind, c.id))));

/* One lookup in flight per pause in the typing; an answer to an older
   question than the box now holds is dropped. */
let pause: ReturnType<typeof setTimeout> | undefined;
onBeforeUnmount(() => pause && clearTimeout(pause));

function onFocus() {
  if (props.disabled) return;
  if (!query.value.trim() && asked.value === null) {
    void ask('');
  }
}

function lookUp(text: string | number | null) {
  const q = String(text ?? '').trim();
  searchError.value = '';
  if (pause) clearTimeout(pause);
  pause = setTimeout(() => void ask(q), q ? 180 : 0);
}

async function ask(q: string) {
  searchError.value = '';
  let answer: AccessCandidate[] = [];
  try {
    answer = await StorageAccessApi.search(q);
  } catch (e) {
    if (query.value.trim() === q) {
      searchError.value = extractError(e, t('storages.access.searchFailed'));
      found.value = [];
      asked.value = null;
    }
    return;
  }
  if (query.value.trim() !== q) return;
  found.value = answer;
  asked.value = q;
}

function choose(c: AccessCandidate) {
  if (props.disabled) return;
  emit('pick', c, levelFor(c, level.value));
  query.value = '';
  found.value = [];
  asked.value = null;
  searchError.value = '';
}

function onEnter() {
  if (props.disabled || !shown.value.length) return;
  const q = query.value.trim().toLowerCase();
  const exact = shown.value.find(
    (c) => c.name.toLowerCase() === q || (c.detail && c.detail.toLowerCase() === q),
  );
  if (exact) {
    choose(exact);
  } else if (shown.value.length === 1) {
    choose(shown.value[0]);
  }
}
</script>

<template>
  <div
    class="space-y-1.5"
    :class="{ 'opacity-60 cursor-not-allowed': disabled }"
    :aria-disabled="disabled ? 'true' : undefined"
    :title="blocker || undefined"
    :data-testid="testid"
  >
    <div class="flex flex-wrap items-start gap-2">
      <div class="relative min-w-0 flex-1 basis-56">
        <Input
          v-model="query"
          type="search"
          size="sm"
          :placeholder="t('storages.access.search')"
          :disabled="disabled"
          :aria-disabled="disabled ? 'true' : undefined"
          :data-testid="`${testid}-search`"
          @focus="onFocus"
          @enter="onEnter"
          @update:model-value="lookUp"
        />
        <ul v-if="shown.length && !disabled" class="row-box absolute z-10 mt-1 w-full rounded-lg shadow-lg">
          <li v-for="c in shown" :key="accessKey(c.kind, c.id)">
            <button
              type="button"
              class="flex w-full items-center gap-2 px-3 py-2 text-start text-sm hover:bg-[var(--fe-bg-hover)]"
              :data-testid="`${testid}-option-${accessKey(c.kind, c.id)}`"
              @click="choose(c)"
            >
              <span class="truncate">{{ c.name }}</span>
              <Badge v-if="c.kind === 'group'" size="xs" tone="brand">{{ t('grants.group') }}</Badge>
              <span v-if="c.detail" class="truncate text-xs text-zinc-500"><bdi>{{ c.detail }}</bdi></span>
            </button>
          </li>
        </ul>
        <p v-else-if="searchError" class="mt-1 text-xs text-rose-600 dark:text-rose-400" :data-testid="`${testid}-error`">
          {{ searchError }}
        </p>
        <p v-else-if="asked !== null && asked === query.trim()" class="mt-1 text-xs text-zinc-500" :data-testid="`${testid}-none`">
          {{ t('storages.access.noMatch') }}
        </p>
      </div>
      <div class="flex items-center gap-2">
        <span class="text-xs font-medium text-zinc-600 dark:text-zinc-300" :data-testid="`${testid}-level-label`">
          {{ t('storages.access.roleForNew') }}
        </span>
        <ChoiceButtons
          :options="levelChoices"
          :model-value="level"
          segmented
          :disabled="disabled"
          :aria-label="t('grants.level')"
          :testid="`${testid}-level`"
          :testid-prefix="`${testid}-level`"
          @update:model-value="(v: string | string[]) => (level = v as AccessLevel)"
        />
      </div>
    </div>
    <p v-if="blocker" class="text-xs text-amber-700 dark:text-amber-400" :data-testid="`${testid}-blocker`">
      {{ blocker }}
    </p>
    <p v-else class="text-xs text-zinc-500 dark:text-zinc-400">{{ t('storages.access.searchHint') }}</p>
  </div>
</template>
