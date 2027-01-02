import type { PassthroughPair, PassthroughReason, ProxyStatus } from '../api.gen.ts';
import { call, post } from '../api.ts';
import type { PageProps } from '../app.tsx';
import { Bind } from '../bind.tsx';
import { Lines, Num, Select, Size, Toggle } from '../fields.tsx';
import { bytes, calendarDate, isLoopback, number } from '../format.ts';
import { SameCa } from '../pairing.tsx';
import { usePolling, useStore } from '../store.ts';
import { Action, Ago, Badge, Card, Empty, Sections, Shared } from '../ui.tsx';
import { LEVELS } from './devices.tsx';

/** As other devices reach it, when this browser has such an address too. */
function EnrollmentAddress() {
  const port = useStore((s) => s.value<number>('enroll.port'));
  const host = location.hostname;
  if (isLoopback(host.replace(/^\[|\]$/g, '')))
    return <code>{`http://<address of this server>:${port}`}</code>;
  const address = `http://${host}:${port}`;
  return <a href={address}>{address}</a>;
}

function Pairs({ pairs }: { pairs: PassthroughPair[] }) {
  return (
    <ul class="plain">
      {pairs.map((pair) => (
        <li key={pair.device + pair.host}>
          <code>{pair.host}</code> on {pair.device}, <Ago at={pair.since} />
        </li>
      ))}
    </ul>
  );
}

const SECTIONS: [id: string, label: string][] = [
  ['proxy/connections', 'Connections'],
  ['proxy/inspection', 'Inspection'],
  ['proxy/ca', 'Certificate authority'],
  ['proxy/enrollment', 'Enrollment'],
  ['proxy/transparent', 'Transparent mode'],
];

export function ProxyPage({ capabilities }: PageProps) {
  const saved = useStore((s) => s.saved?.proxy.enabled ?? false);
  const redirects = useStore((s) => s.value<boolean>('transparent.enabled'));
  const captures = useStore((s) => s.value<boolean>('transparent.redirect_dns'));
  const first = useStore((s) => s.first);
  const { data, reload } = usePolling<ProxyStatus>('/proxy', 3);
  const then = (request: Promise<unknown>) => request.then(reload);
  const passedFor = (reason: PassthroughReason) =>
    data?.passthrough.filter((pair) => pair.reason === reason) ?? [];
  const refused = passedFor('certificate-refused');
  const blocked = data?.refused ?? [];
  const asking = passedFor('client-certificate');
  return (
    <>
      <Sections items={SECTIONS} />
      <Card
        title="Filtering proxy"
        id="proxy/connections"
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
          <Shared>
            <Select
              path="proxy.default_level"
              label="Devices without their own level"
              options={LEVELS.slice(0, 2)}
              help="Inspection is chosen for each device under Devices."
            />
          </Shared>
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
        id="proxy/inspection"
        help="Only for devices with the level “Inspect HTTPS” that trust this server’s CA."
      >
        <Shared>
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
          <div class="halves">
            <Lines path="proxy.exclude" label="Never inspect" placeholder="intranet.example.com" />
          </div>
        </Shared>
        <div class="grid">
          <Size
            path="proxy.body_buffer"
            label="Memory for rewriting one page"
            minimum="64KiB"
            help="A page that needs more is delivered without changes."
          />
          <Select
            path="proxy.download_buffer"
            label="Buffer for slow downloads"
            options={[
              ['auto', 'Automatic, by free memory'],
              ['small', 'Small: saves memory'],
              ['large', 'Large: faster from distant servers'],
            ]}
            help="How much of a download waits here when a device takes it slowly: about 0.6 or 2 MiB. Automatic is small while less than 256 MiB are free. Applies to new connections."
          />
        </div>
        {refused.length > 0 && (
          <>
            <h3>Stopped inspecting</h3>
            <p class="help">
              These apps refused the certificate, usually because they only accept their own. They connect
              directly now.
            </p>
            <Pairs pairs={refused} />
            <Action run={() => then(call('DELETE', '/proxy/passthrough'))}>Try inspecting them again</Action>
          </>
        )}
        {blocked.length > 0 && (
          <>
            <h3>Refusing the certificate</h3>
            <p class="help">
              The policy of these devices goes on inspecting, so these apps get no connection. A host leaves
              this list once the device accepts the certificate for it.
            </p>
            <Pairs pairs={blocked} />
          </>
        )}
        {asking.length > 0 && (
          <>
            <h3>Asking for a client certificate</h3>
            <p class="help">
              Only the device has the certificate, so these connections pass without inspection. Each new
              connection asks again.
            </p>
            <Pairs pairs={asking} />
          </>
        )}
      </Card>

      <Card
        title="Certificate authority"
        id="proxy/ca"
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
              <dd>{calendarDate(data.ca.expires)}</dd>
              <dt>Private key</dt>
              <dd>
                {capabilities.isolated_ca
                  ? 'Readable only by the proxy process'
                  : 'Protected by file permissions; the DNS process runs as the same user'}
              </dd>
            </dl>
            {data.ca.joined && (
              <p class="help">
                From the paired instance, which has the root key. Both use it for your devices.
              </p>
            )}
            {first !== null && <SameCa first={first} own={data.ca.fingerprint} reload={reload} />}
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
          <Empty>Created when the proxy runs for the first time.</Empty>
        )}
      </Card>

      <Card
        title="Enrollment page"
        id="proxy/enrollment"
        help={
          <>
            Devices open <EnrollmentAddress /> to install the CA and find the proxy settings.
          </>
        }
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
        id="proxy/transparent"
        help="For a server that is the router of the network: filters devices without any setting on them."
      >
        <Toggle
          path="transparent.enabled"
          label="Redirect web traffic of the interfaces below"
          disabled={!capabilities.transparent && !redirects}
          help={
            capabilities.transparent
              ? 'Direct connections return by themselves when the proxy stops.'
              : 'Needs Linux with nftables and a daemon started as root.'
          }
        />
        <div class="halves">
          <Lines path="transparent.interfaces" label="LAN interfaces" placeholder="br-lan" />
        </div>
        <Toggle
          path="transparent.redirect_dns"
          label="Answer queries to other DNS servers"
          help="For devices and apps with a DNS server of their own, such as 8.8.8.8. DNS over TLS and QUIC to other servers is refused, so a phone with a provider as its private DNS has no internet until that is off."
        />
        {captures && (
          <div class="halves">
            <Lines
              path="transparent.dns_exempt"
              label="Devices that may ask others"
              placeholder="192.168.1.5"
              help="Such as a DNS server of your own in this network."
            />
          </div>
        )}
        <div class="grid">
          <Num path="transparent.port" label="Internal port" min={1} max={65535} />
        </div>
      </Card>
    </>
  );
}
