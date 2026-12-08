import { describe, it, expect, beforeEach, afterEach, jest } from '@jest/globals';
import { LogicMonitorClient } from './client.js';

// Request shapes LogicMonitor rejected in production tool calls.
describe('LogicMonitorClient request shapes', () => {
  let fetchMock: jest.MockedFunction<typeof fetch>;
  let originalFetch: typeof fetch;

  beforeEach(() => {
    originalFetch = global.fetch;
    fetchMock = jest.fn<typeof fetch>();
    global.fetch = fetchMock;
    fetchMock.mockResolvedValue({
      ok: true,
      status: 200,
      headers: new Headers(),
      json: async () => ({ total: 0, items: [] }),
    } as Response);
  });

  afterEach(() => {
    global.fetch = originalFetch;
  });

  function newClient() {
    return new LogicMonitorClient({ company: 'acme', bearerToken: 'test-token' });
  }

  function calledURL(): URL {
    return new URL(String(fetchMock.mock.calls[0][0]));
  }

  it('sends instance-data start/end in epoch seconds when given milliseconds', async () => {
    // LM answered 400 "Start time must be before current time" to a 24h window
    // passed in milliseconds: its data endpoint reads epoch seconds.
    await newClient().getDeviceDataSourceInstanceData(1, 2, 3, {
      start: 1796315400000,
      end: 1796401800000,
    });
    const url = calledURL();
    expect(url.searchParams.get('start')).toBe('1796315400');
    expect(url.searchParams.get('end')).toBe('1796401800');
  });

  it('keeps instance-data start/end already in epoch seconds', async () => {
    await newClient().getDeviceDataSourceInstanceData(1, 2, 3, { start: 1796315400, end: 1796401800 });
    const url = calledURL();
    expect(url.searchParams.get('start')).toBe('1796315400');
    expect(url.searchParams.get('end')).toBe('1796401800');
  });

  it('lists services as resources of type service, not the /service/services path LM answers 415', async () => {
    await newClient().listServices({ filter: 'name~"web"' });
    const url = calledURL();
    expect(url.pathname).toMatch(/\/device\/devices$/);
    expect(url.searchParams.get('filter')).toBe('deviceType:6,name~"web"');
  });

  it('gets one service through the resource endpoint', async () => {
    await newClient().getService(42);
    expect(calledURL().pathname).toMatch(/\/device\/devices\/42$/);
  });
});
