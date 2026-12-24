import type { ProxyStatus } from '../api.gen.ts';
import { call, post } from '../api.ts';
import type { PageProps } from '../app.tsx';
import { Bind } from '../bind.tsx';
import { Lines, Num, Select, Size, Toggle } from '../fields.tsx';
import { ago, bytes, number } from '../format.ts';
import { usePolling, useStore } from '../store.ts';
import { Action, Badge, Card } from '../ui.tsx';
import { LEVELS } from './devices.tsx';

export function ProxyPage({ capabilities }: PageProps) {
  const store = useStore();
  const { data, reload } = usePolling<ProxyStatus>('/proxy', 3);
  const saved = store.saved?.proxy.enabled ?? false;
  const then = (request: Promise<unknown>) => request.then(reload);
  const date = (unix: number) => new Date(unix * 1000).toLocaleDateString();
  return (
    <>
      <Card
        title="Filtering proxy"
        help="Filters connections of devices that use it. DNS keeps working when the proxy is off or fails."
      >
        <Toggle path="proxy.enabled" label="Run the proxy" />
        {saved && data && (
          <p>
            <Badge kind={data.running ? 'good' : 'bad'}>{data.running ? 'Running' : 'Not running'}</Badge>{' '}
            {data.running &&
              `${number(data.connections)} connections, ${bytes(data.resident)} of memory, ${number(data.rules)} rules, ${number(data.blocked)} requests blocked`}
            {data.error && <span class="issue">{data.error}</span>}
          </p>
        )}
        <Bind path="proxy.bind" label="Accept proxy connections on" />
        <div class="grid">
          <Num path="proxy.port" label="Port" min={1} max={65535} />
          <Select
            path="proxy.default_level"
            label="Devices without their own level"
            options={LEVELS.slice(0, 2)}
            help="Inspection is chosen for each device under Devices."
          />
          <Num path="proxy.max_connections" label="Most connections at once" min={16} />
          <Select
            path="proxy.over_limit"
            label="Above that limit"
            options={[
              ['passthrough', 'Connect without filtering'],
              ['refuse', 'Refuse the connection'],
            ]}
          />
        </div>
      </Card>

      <Card
        title="Inspection"
        help="Only for devices with the level “Inspect HTTPS” that trust this server’s CA."
      >
        <Toggle
          path="proxy.cosmetics"
          label="Hide page elements"
          help="Applies the cosmetic rules of your lists."
        />
        <Toggle
          path="proxy.scriptlets"
          label="Run scriptlets"
          help={`Small scripts that rules add to pages. ${data?.running ? `${data.scriptlets} are available.` : ''}`}
        />
        <Toggle
          path="proxy.default_exclusions"
          label="Never inspect banks, health, government and update services"
        />
        <Lines path="proxy.exclude" label="Never inspect" placeholder="intranet.example.com" />
        <Size
          path="proxy.body_buffer"
          label="Memory for rewriting one page"
          minimum="64KiB"
          help="A page that needs more is delivered without changes."
        />
        {data && data.passthrough.length > 0 && (
          <>
            <h3>Stopped inspecting</h3>
            <p class="help">
              These apps refused the certificate, usually because they only accept their own. They connect
              directly now.
            </p>
            <ul class="plain">
              {data.passthrough.map((pair) => (
                <li key={pair.device + pair.host}>
                  <code>{pair.host}</code> on {pair.device}, {ago(pair.since)}
                </li>
              ))}
            </ul>
            <Action run={() => then(call('DELETE', '/proxy/passthrough'))}>Try inspecting them again</Action>
          </>
        )}
      </Card>

      <Card
        title="Certificate authority"
        help="Unique to this installation. A device that trusts it lets this server read its HTTPS traffic."
      >
        {data?.ca ? (
          <>
            <dl class="facts">
              <dt>SHA-256 fingerprint</dt>
              <dd>
                <code class="wrap">{data.ca.fingerprint}</code>
              </dd>
              <dt>Valid until</dt>
              <dd>{date(data.ca.expires)}</dd>
              <dt>Private key</dt>
              <dd>
                {capabilities.isolated_ca
                  ? 'Readable only by the proxy process'
                  : 'Protected by file permissions; the DNS process runs as the same user'}
              </dd>
            </dl>
            <div class="actions">
              <a class="button" href="/api/v1/proxy/ca" download>
                Download certificate
              </a>
              <Action
                kind="danger"
                confirm="Replace the CA? Every enrolled device must install the new certificate."
                run={() => then(post('/proxy/ca/rotate'))}
              >
                Replace CA
              </Action>
            </div>
          </>
        ) : (
          <p class="empty">Created when the proxy runs for the first time.</p>
        )}
      </Card>

      <Card
        title="Enrollment page"
        help={`Devices open http://<server>:${store.value<number>('enroll.port')} to install the CA and find the proxy settings.`}
      >
        <Toggle path="enroll.enabled" label="Serve the enrollment page while the proxy runs" />
        <Bind path="enroll.bind" label="Serve it on" />
        <div class="grid">
          <Num path="enroll.port" label="Port" min={1} max={65535} />
          <Num path="enroll.test_port" label="HTTPS port of the trust test" min={1} max={65535} />
        </div>
      </Card>

      <Card
        title="Transparent mode"
        help="For a server that is the router of the network: filters devices without any setting on them."
      >
        <Toggle
          path="transparent.enabled"
          label="Redirect web traffic of the interfaces below"
          disabled={!capabilities.transparent && !store.value<boolean>('transparent.enabled')}
          help={
            capabilities.transparent
              ? 'Direct connections return by themselves when the proxy stops.'
              : 'Needs Linux with nftables and a daemon started as root.'
          }
        />
        <Lines path="transparent.interfaces" label="LAN interfaces" placeholder="br-lan" />
        <div class="grid">
          <Num path="transparent.port" label="Internal port" min={1} max={65535} />
        </div>
      </Card>
    </>
  );
}
