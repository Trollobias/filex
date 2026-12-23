import { describe, expect, it, vi, beforeEach, afterEach } from 'vitest';
import { flushPromises, mount } from '@vue/test-utils';
import { createPinia, setActivePinia } from 'pinia';
import { createI18n } from 'vue-i18n';

import en from '@/locales/en.json';
import coreEn from '@brftech/filex-core/src/locales/en';
import External from '@/views/External.vue';
import PreviewModal from '@brftech/filex-core/src/modals/PreviewModal.vue';
import { pickOption } from '../helpers/choiceSelect';

const { extApi } = vi.hoisted(() => ({
  extApi: {
    list: vi.fn(async () => [
      {
        id: 'onlyoffice',
        url: 'https://oo.example',
        jwt_secret_set: true,
        enabled: false,
        last_checked_at: null,
        last_state: 'healthy',
        last_error: null,
        advisories: [],
        callback_url: '',
        internal_url: '',
        server_url: 'https://oo.example',
      },
      {
        id: 'collabora',
        url: 'https://code.example',
        jwt_secret_set: false,
        enabled: true,
        last_checked_at: null,
        last_state: 'healthy',
        last_error: null,
        advisories: [],
        callback_url: '',
        internal_url: 'http://collabora:9980',
        server_url: 'http://collabora:9980',
        wopi_base_url: 'https://files.example',
        provider: 'both',
      },
    ]),
    update: vi.fn(async (_id: string, patch: Record<string, unknown>) => ({
      id: 'collabora',
      url: 'https://code.example',
      jwt_secret_set: false,
      enabled: true,
      last_checked_at: null,
      last_state: 'healthy',
      last_error: null,
      advisories: [],
      callback_url: '',
      internal_url: 'http://collabora:9980',
      server_url: 'http://collabora:9980',
      ...patch,
    })),
    test: vi.fn(async () => ({
      service: 'collabora',
      serverReachable: true,
      state: 'healthy',
      serverDetail: null,
      error: null,
      advisories: [],
      publicURL: 'https://files.example',
      serverURL: 'http://collabora:9980',
      serviceToFilex: { checked: false, ok: true },
      unsaved: false,
    })),
  },
}));

vi.mock('@/api/external', () => ({
  ExternalApi: extApi,
  externalPublicURL: () => 'https://files.example',
  probeServiceFromBrowser: vi.fn(async () => ({ reachable: true })),
}));

if (typeof HTMLDialogElement !== 'undefined' && !HTMLDialogElement.prototype.showModal) {
  HTMLDialogElement.prototype.showModal = function () {
    this.setAttribute('open', '');
  };
  HTMLDialogElement.prototype.close = function () {
    this.removeAttribute('open');
  };
}

describe('Collabora Online settings and office provider switcher', () => {
  beforeEach(() => {
    setActivePinia(createPinia());
    vi.clearAllMocks();
    vi.stubGlobal('fetch', vi.fn(async () => ({ ok: true, json: async () => ({}) }) as Response));
    const origAppend = document.head.appendChild.bind(document.head);
    vi.spyOn(document.head, 'appendChild').mockImplementation(<T extends Node>(node: T): T => {
      if ((node as unknown as HTMLElement)?.tagName === 'SCRIPT') {
        const script = node as unknown as HTMLScriptElement;
        queueMicrotask(() => script.onerror?.(new Event('error')));
        return node;
      }
      return origAppend(node);
    });
  });

  afterEach(() => {
    vi.restoreAllMocks();
  });

  it('renders Collabora Online card in External.vue and saves wopi_base_url + provider', async () => {
    const i18n = createI18n({ legacy: false, locale: 'en', messages: { en } });
    const w = mount(External, { global: { plugins: [i18n] }, attachTo: document.body });
    await flushPromises();

    expect(w.text()).toContain('Collabora Online');
    const card = w.get('[data-testid="external-card-collabora"]');
    expect(card.find('[data-testid="external-wopi-base-url-collabora"]').exists()).toBe(true);
    expect(card.find('[data-testid="external-office-provider"]').exists()).toBe(true);

    await pickOption(card, 'collabora');
    await card.get('input[placeholder="https://files.example"]').setValue('https://wopi.example');
    const buttons = card.findAll('button');
    await buttons[buttons.length - 1].trigger('click');
    await flushPromises();

    expect(extApi.update).toHaveBeenCalledWith(
      'collabora',
      expect.objectContaining({
        wopi_base_url: 'https://wopi.example',
        provider: 'collabora',
      }),
    );
    w.unmount();
  });

  it('shows office provider switcher when both are enabled and launches Collabora WOPI form POST', async () => {
    const fetchMock = vi.spyOn(globalThis, 'fetch').mockResolvedValue({
      ok: true,
      json: async () => ({
        actionUrl: 'https://code.example/browser/dist/cool.html',
        accessToken: 'signed-wopi-tok',
        accessTokenTtl: 1700003600000,
        wopiSrc: 'https://files.example/wopi/files/MTo=',
      }),
    } as Response);
    const submitSpy = vi.spyOn(HTMLFormElement.prototype, 'submit').mockImplementation(() => {});

    const i18n = createI18n({ legacy: false, locale: 'en', messages: { en: coreEn } });
    const w = mount(PreviewModal, {
      props: {
        open: true,
        file: { path: 'docs://report.docx', basename: 'report.docx', extension: 'docx', type: 'file' } as never,
        inOffice: true,
        previewUrl: () => '/preview',
        downloadUrl: () => '/download',
        onlyOfficeBase: 'https://oo.example',
        onlyOfficeConfigEndpoint: '/api/files/onlyoffice/config',
        collaboraBase: 'https://code.example',
        collaboraConfigEndpoint: '/api/files/collabora/config',
        officeProvider: 'both',
        locale: 'en',
      },
      global: { plugins: [i18n] },
      attachTo: document.body,
    });
    await new Promise((r) => setTimeout(r, 10));
    await flushPromises();

    expect(w.find('[data-testid="office-provider-switch"]').exists()).toBe(true);
    await w.get('[data-testid="office-provider-collabora"]').trigger('click');
    await new Promise((r) => setTimeout(r, 10));
    await flushPromises();

    expect(fetchMock).toHaveBeenCalledWith(
      '/api/files/collabora/config',
      expect.objectContaining({ method: 'POST' }),
    );
    expect(submitSpy).toHaveBeenCalled();
    const submittedForm = submitSpy.mock.instances[0] as HTMLFormElement;
    expect(submittedForm.action).toContain('https://code.example/browser/dist/cool.html');
    expect(submittedForm.action).toContain('WOPISrc=');
    expect(w.find('[data-testid="office-fallback"]').exists()).toBe(false);
    expect(
      w.find('iframe.fe-preview__office-frame').exists() ||
        document.querySelector('iframe.fe-preview__office-frame') !== null,
    ).toBe(true);
    w.unmount();
  });
});
