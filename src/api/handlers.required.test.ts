import { describe, it, expect, jest } from '@jest/globals';
import { LogicMonitorHandlers } from './handlers.js';
import { LogicMonitorClient } from './client.js';
import { MCPError } from '../utils/core/error-handler.js';

describe('required arguments', () => {
  it('names a missing deviceId instead of calling LM with "undefined" in the path', async () => {
    const listDeviceDataSources = jest.fn();
    const handlers = new LogicMonitorHandlers({ listDeviceDataSources } as unknown as LogicMonitorClient);

    const call = handlers.handleToolCall('list_resource_datasources', { x_reason: 'datasources on a resource' });

    await expect(call).rejects.toBeInstanceOf(MCPError);
    await expect(call).rejects.toThrow(/list_resource_datasources requires deviceId/);
    expect(listDeviceDataSources).not.toHaveBeenCalled();
  });

  it('lets a complete call through', async () => {
    const listDeviceDataSources = jest.fn<() => Promise<unknown>>().mockResolvedValue({ items: [] });
    const handlers = new LogicMonitorHandlers({ listDeviceDataSources } as unknown as LogicMonitorClient);

    await handlers.handleToolCall('list_resource_datasources', { deviceId: 3619 });

    expect(listDeviceDataSources).toHaveBeenCalled();
  });
});
