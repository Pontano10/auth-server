import {
  simulatedActivity,
  simulatedLoginHistory,
  simulatedLogoutDeliveries,
} from './simulated-data';

describe('Datos simulados', () => {
  const now = new Date('2026-10-25T12:00:00Z');

  it('son estables entre visitas', () => {
    expect(simulatedActivity(now)).toEqual(simulatedActivity(now));
    expect(simulatedLoginHistory('u-1', now)).toEqual(simulatedLoginHistory('u-1', now));
  });

  it('tienen una forma coherente', () => {
    const activity = simulatedActivity(now);
    expect(activity.hourly).toHaveLength(24);
    expect(activity.loginsOk).toBe(activity.hourly.reduce((a, b) => a + b, 0));
    const history = simulatedLoginHistory('u-1', now, 5);
    expect(history).toHaveLength(5);
    expect(history[0].at > history[4].at).toBe(true);
    const deliveries = simulatedLogoutDeliveries(now, 10);
    expect(deliveries.every((d) => (d.state === 'DELIVERED') === (d.lastError === null))).toBe(
      true,
    );
  });
});
