import type { DeviceConfig, Level, PolicyConfig, SeenDevice } from '../api.gen.ts';
import type { PageProps } from '../app.tsx';
import { Lines, Select, Text } from '../fields.tsx';
import { ago, number, percent } from '../format.ts';
import { usePolling, useStore } from '../store.ts';
import { Card, Empty } from '../ui.tsx';
import { uniqueId } from './filters.tsx';

export const LEVELS: [Level, string][] = [
  ['dns', 'DNS only'],
  ['connection', 'DNS and connections'],
  ['inspect', 'Inspect HTTPS (needs the CA)'],
];

export function Devices({ capabilities }: PageProps) {
  const store = useStore();
  const devices = store.value<DeviceConfig[]>('device');
  const policies = store.value<PolicyConfig[]>('policy');
  const { data } = usePolling<SeenDevice[]>('/devices', 5);
  const names = [...new Set(['default', ...policies.map((p) => p.name)])];
  const add = (matches: string[], name: string) =>
    store.set('device', [
      ...devices,
      {
        id: uniqueId(
          name,
          devices.map((d) => d.id),
        ),
        name,
        match: matches,
        policy: 'default',
        level: null,
      },
    ]);
  const unknown =
    data?.filter((d) => !d.device && !devices.some((c) => c.match.includes(d.mac ?? d.address))) ?? [];
  return (
    <>
      <Card
        title="Your devices"
        help={`Match a device by its address${capabilities.mac_matching ? ' or MAC address' : ''}. Phones change their MAC address per network unless you turn that off.`}
        actions={
          <button type="button" onClick={() => add([], 'New device')}>
            Add device
          </button>
        }
      >
        {devices.length === 0 && <Empty>No devices configured. Every client uses the default policy.</Empty>}
        <ul class="items">
          {devices.map((device, index) => {
            const seen = data?.filter((d) => d.device === device.id) ?? [];
            const path = `device.${index}`;
            return (
              <li key={index}>
                <details open={device.match.length === 0}>
                  <summary>
                    <strong>{device.name || device.id}</strong>{' '}
                    <span class="help">
                      Policy {device.policy}
                      {device.level && `, ${LEVELS.find(([level]) => level === device.level)?.[1]}`}
                      {seen[0] && `, last seen ${ago(seen[0].last_seen)} at ${seen[0].address}`}
                    </span>
                  </summary>
                  <div class="grid">
                    <Text path={`${path}.name`} label="Name" />
                    <Text path={`${path}.id`} label="Id" />
                    <Select path={`${path}.policy`} label="Policy" options={names.map((n) => [n, n])} />
                    {capabilities.proxy && (
                      <Select
                        path={`${path}.level`}
                        label="Filtering level"
                        empty="Same as other devices"
                        options={LEVELS}
                        help="Levels above DNS need the proxy."
                      />
                    )}
                    <Lines
                      path={`${path}.match`}
                      label="Addresses"
                      placeholder={'192.168.1.20\naa:bb:cc:dd:ee:ff'}
                    />
                  </div>
                  <button
                    type="button"
                    class="danger"
                    onClick={() =>
                      store.set(
                        'device',
                        devices.filter((_, n) => n !== index),
                      )
                    }
                  >
                    Remove device
                  </button>
                </details>
              </li>
            );
          })}
        </ul>
      </Card>
      <Card title="Other clients" help="Clients seen since the daemon started that match no device.">
        {unknown.length === 0 ? (
          <Empty>None.</Empty>
        ) : (
          <div class="scroll">
            <table>
              <thead>
                <tr>
                  <th>Address</th>
                  <th>MAC address</th>
                  <th>Last seen</th>
                  <th class="num">Queries</th>
                  <th class="num">Blocked</th>
                  <th />
                </tr>
              </thead>
              <tbody>
                {unknown.map((client) => (
                  <tr key={client.address}>
                    <td>
                      <a href={`#queries/client=${encodeURIComponent(client.address)}`}>{client.address}</a>
                    </td>
                    <td>{client.mac ?? '–'}</td>
                    <td>{ago(client.last_seen)}</td>
                    <td class="num">{number(client.queries)}</td>
                    <td class="num">{percent(client.blocked, client.queries)}</td>
                    <td class="num">
                      <button
                        type="button"
                        onClick={() => add([client.mac ?? client.address], client.address)}
                      >
                        Configure
                      </button>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </Card>
    </>
  );
}
