// #117 — Folder access (views/AdminGrants.vue) names a grant on a storage's
// root as what it is: the whole storage. It used to print "/" in the Path
// column - a path nobody typed - on the one page whose job is to say who has
// what, where; the confirmation asked to revoke access to "alpha://". A
// group's folders (views/GroupEdit.vue) say it the same way (lib/grantPlace).
import { afterEach, describe, expect, it, vi } from 'vitest';
import { flushPromises, mount } from '@vue/test-utils';
import { createPinia, setActivePinia } from 'pinia';
import { createI18n } from 'vue-i18n';

import en from '@/locales/en.json';
import tr from '@/locales/tr.json';
import { grantPlace, isWholeStorage } from '@/lib/grantPlace';
import { closeRowMenus, openRowMenu, pickMenuItem } from '../helpers/rowMenu';

const { grantsApi } = vi.hoisted(() => ({
  grantsApi: {
    list: vi.fn(async () => [
      {
        id: 1, storage_id: 1, storage_name: 'alpha', path: 'alpha://', path_prefix: '', is_dir: true,
        kind: 'user', user_id: 5, user_email: 'alice@example.com', user_name: 'Alice', level: 'editor', created_at: '',
      },
      {
        id: 2, storage_id: 1, storage_name: 'alpha', path: 'alpha://Team', path_prefix: 'Team', is_dir: true,
        kind: 'group', group_id: 3, group_name: 'Finance', level: 'viewer', created_at: '',
      },
    ]),
    remove: vi.fn(async () => {}),
  },
}));
vi.mock('@/api/grants', () => ({ AdminGrantsApi: grantsApi }));

import AdminGrants from '@/views/AdminGrants.vue';

const t = (key: string, values?: Record<string, unknown>) =>
  createI18n({ legacy: false, locale: 'en', messages: { en } }).global.t(key, values ?? {});

afterEach(() => {
  closeRowMenus();
  vi.restoreAllMocks();
});

describe('lib/grantPlace', () => {
  it('a grant on the root is the whole storage; any other is its address', () => {
    expect(isWholeStorage({ path_prefix: '' })).toBe(true);
    expect(isWholeStorage({ path_prefix: '/' })).toBe(true);
    expect(isWholeStorage({ path_prefix: 'Team' })).toBe(false);
    expect(grantPlace({ storage_name: 'alpha', path_prefix: '' }, t)).toBe('alpha (whole storage)');
    expect(grantPlace({ storage_name: 'alpha', path_prefix: 'Team/Reports' }, t)).toBe('alpha://Team/Reports');
  });
});

describe('Folder access', () => {
  async function page(locale: 'en' | 'tr' = 'en') {
    setActivePinia(createPinia());
    const i18n = createI18n({ legacy: false, locale, fallbackLocale: 'en', messages: { en, tr } });
    const w = mount(AdminGrants, { global: { plugins: [i18n] }, attachTo: document.body });
    await flushPromises();
    return w;
  }

  it('says "Whole storage" for a grant on the root, never "/"', async () => {
    const w = await page('tr');
    const badge = w.get('[data-testid="grant-whole-storage"]');
    expect(badge.text()).toBe('Tüm depo');
    const cells = w.findAll('.tbl-mono').map((c) => c.text());
    expect(cells).toContain('Team/…');
    expect(cells, 'the root is not a path of "/"').not.toContain('/');
    w.unmount();
  });

  it('asks to revoke "alpha (whole storage)", and finds it by those words', async () => {
    const confirm = vi.spyOn(window, 'confirm').mockReturnValue(false);
    const w = await page();
    await w.get('input[type="search"]').setValue('whole');
    await flushPromises();
    expect(w.findAll('[data-testid="grant-whole-storage"]')).toHaveLength(1);
    expect(w.text()).not.toContain('Finance');

    await openRowMenu(w, 'grant-actions-u1');
    await pickMenuItem('grant-actions-u1-revoke');
    expect(String(confirm.mock.calls[0][0])).toContain('alpha (whole storage)');
    expect(grantsApi.remove).not.toHaveBeenCalled();
    w.unmount();
  });

  it('opens the Grant access modal, browses folders, and submits POST /files/permissions', async () => {
    const { api } = await import('@/api/client');
    const getSpy = vi.spyOn(api, 'get').mockImplementation(async (url: string) => {
      if (url === '/admin/storages') {
        return { data: [{ id: 1, name: 'alpha', driver: 'smb', enabled: true, rbac_enabled: true }] };
      }
      if (url === '/files/manager') {
        return { data: { files: [{ basename: 'Team', relativePath: 'Team', type: 'dir' }] } };
      }
      if (url === '/files/permissions/users') {
        return { data: { users: [{ id: 5, email: 'alice@example.com', display_name: 'Alice', role: 'user' }] } };
      }
      if (url === '/files/permissions/groups') {
        return { data: { groups: [] } };
      }
      return { data: {} };
    });
    const postSpy = vi.spyOn(api, 'post').mockResolvedValue({ data: { id: 11 } });

    const w = await page();
    const btn = w.get('[data-testid="grants-add-button"]');
    expect(btn.attributes('disabled')).toBeUndefined();
    await btn.trigger('click');
    await flushPromises();

    expect(w.find('[data-testid="grants-add-modal"]').exists()).toBe(true);
    expect(w.get('[data-testid="grants-modal-role-label"]').text()).toBe(en.grants.roleLabel);

    await w.get('[data-testid="grants-modal-dir-Team"]').trigger('click');
    await flushPromises();
    expect((w.get('[data-testid="grants-modal-path"] input').element as HTMLInputElement).value).toBe('Team');

    await w.get('[data-testid="grants-modal-person-search"] input').trigger('focus');
    await flushPromises();
    await w.get('[data-testid="grants-modal-person-option-u5"]').trigger('click');
    await w.get('[data-testid="grants-modal-level-editor"]').trigger('click');
    await w.get('[data-testid="grants-modal-submit"]').trigger('click');
    await flushPromises();

    expect(postSpy).toHaveBeenCalledWith('/files/permissions', {
      path: 'alpha://Team',
      user_id: 5,
      level: 'editor',
    });
    getSpy.mockRestore();
    postSpy.mockRestore();
    w.unmount();
  });

  it('disables Grant access with a clear notice when the user lacks share.users', async () => {
    const { useAuthStore } = await import('@/stores/auth');
    setActivePinia(createPinia());
    const auth = useAuthStore();
    auth.user = { id: 99, email: 'auditor@example.com', role: 'user' } as never;
    auth.permissions = ['admin.grants'];

    const i18n = createI18n({ legacy: false, locale: 'en', fallbackLocale: 'en', messages: { en, tr } });
    const w = mount(AdminGrants, { global: { plugins: [i18n] }, attachTo: document.body });
    await flushPromises();

    const btn = w.get('[data-testid="grants-add-button"]');
    expect(btn.attributes('disabled')).toBeDefined();
    expect(btn.attributes('aria-disabled')).toBe('true');
    expect(w.get('[data-testid="grants-no-permission-notice"]').text()).toContain(en.grants.addModalNoPermission);
    w.unmount();
  });

  it('renders Open in Files deep links when /explore is registered', async () => {
    const { createMemoryHistory, createRouter } = await import('vue-router');
    setActivePinia(createPinia());
    const i18n = createI18n({ legacy: false, locale: 'en', fallbackLocale: 'en', messages: { en, tr } });
    const router = createRouter({
      history: createMemoryHistory(),
      routes: [
        { path: '/grants', component: { template: '<div />' } },
        { path: '/explore', component: { template: '<div />' } },
      ],
    });
    await router.push('/grants');
    await router.isReady();
    const w = mount(AdminGrants, { global: { plugins: [i18n, router] }, attachTo: document.body });
    await flushPromises();

    const links = w.findAll('[data-testid="grant-files-link"]').map((l) => l.attributes('href') ?? '');
    expect(links).toContain('/explore?storage=alpha');
    expect(links.some((h) => h.includes('select=alpha://Team') || h.includes('select=alpha%3A%2F%2FTeam'))).toBe(true);
    w.unmount();
  });
});
