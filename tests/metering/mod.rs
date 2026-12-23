//! Separate mTLS authority and explicit approved budgets for loopback tests.
use super::{
    Data,
    transport::{self, Socket},
    *,
};
use dn7_protocol::{
    metering::v1::{
        self, Acquire, Body, Control, Direction, Granted, Kind, Message, Open, Report, Return, Task,
    },
    types::{ByteCount, SequenceNumber, UtcTimestamp},
};
use futures_util::{SinkExt, StreamExt};
use std::{
    net::{SocketAddr, TcpListener},
    os::unix::fs::DirBuilderExt,
    time::{Duration, SystemTime, UNIX_EPOCH},
};
use tokio::time::timeout;
use tokio_rustls::TlsConnector;
use tokio_tungstenite::tungstenite::Message as Frame;

pub(super) struct Meter {
    pub dir: Data,
    pub address: SocketAddr,
    pub identity: TlsConnector,
    pub stranger: TlsConnector,
    pub role: Open,
    pub config: Value,
}
impl Meter {
    pub fn new(data: &Data, input: &Value) -> Self {
        let dir = Data::new();
        fs::DirBuilder::new().mode(0o700).create(&dir.0).unwrap();
        let ca = transport::authority(&dir, "control-ca.der", "control");
        let role: Open = serde_json::from_value(
            json!({"relay_id":input["relay_id"],"instance_id":input["instance_id"]}),
        )
        .unwrap();
        let name = format!("{}.meter", role.instance_id);
        let leaf = dir.0.join(format!("{}.der", role.instance_id));
        let identity = transport::named_client(&ca, Some(leaf), Some(&name));
        let stranger = transport::named_client(&ca, None, Some(&name));
        let address = TcpListener::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap();
        let binding = &input["bindings"][0];
        let end = (SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_millis()
            + 3_600_000) as i64;
        let config = json!({"control":address,"instances":[{"relay_id":role.relay_id,"instance_id":role.instance_id,
            "budgets":[{"budget_ref":binding["budget_ref"],"owner_id":binding["owner_id"],
            "bps":5_000_000,"burst_bytes":"156250","high_bytes":"800",
            "expires_at":UtcTimestamp::from_unix_millis(end).unwrap()}]}]});
        fs::write(dir.0.join("metering.json"), config.to_string()).unwrap();
        let catalog = json!({"free":{"monthly_high_speed_bytes":"1000"},"pro":{},"ultra":{}});
        fs::write(data.0.join("membership.json"), catalog.to_string()).unwrap();
        Self {
            dir,
            address,
            identity,
            stranger,
            role,
            config,
        }
    }
    pub async fn dial(&self) -> Socket {
        let socket = transport::dial(self.address, &self.identity, v1::CONTROL_PATH)
            .await
            .unwrap();
        assert_eq!(
            socket.get_ref().get_ref().1.protocol_version(),
            Some(tokio_rustls::rustls::ProtocolVersion::TLSv1_3)
        );
        socket
    }
    pub async fn open(&self) -> Channel {
        let mut socket = self.dial().await;
        let Body::Ready(control) = exchange(&mut socket, Body::Open(self.role)).await else {
            panic!("meter startup failed")
        };
        Channel { socket, control }
    }
}
pub(super) fn message(body: Body) -> Message {
    Message {
        request_id: Some(Uuid::new_v4().to_string().parse().unwrap()),
        body,
    }
}
pub(super) async fn write(socket: &mut Socket, request: &Message) {
    let payload = String::from_utf8(v1::encode(Direction::Up, request).unwrap()).unwrap();
    socket.send(Frame::text(payload)).await.unwrap();
}
pub(super) async fn read(socket: &mut Socket) -> Message {
    let Frame::Text(data) = timeout(Duration::from_secs(3), socket.next())
        .await
        .unwrap()
        .unwrap()
        .unwrap()
    else {
        panic!("expected text message")
    };
    v1::decode(Direction::Down, data.as_bytes()).unwrap()
}
async fn exchange(socket: &mut Socket, body: Body) -> Body {
    let request = message(body);
    write(socket, &request).await;
    let reply = read(socket).await;
    assert!(reply.is_reply_to(&request));
    reply.body
}
pub(super) struct Channel {
    pub socket: Socket,
    pub control: Control,
}
impl Channel {
    pub fn task(&self, id: impl ToString, kind: Kind) -> Acquire {
        Acquire {
            control: self.control,
            budget_ref: "example-budget".into(),
            kind,
            task_id: id.to_string().parse().unwrap(),
        }
    }
    pub async fn call(&mut self, body: Body) -> Body {
        exchange(&mut self.socket, body).await
    }
    pub async fn reject(&mut self, body: Body) {
        assert!(matches!(self.call(body).await, Body::Denied(_)));
    }
    pub async fn acquire(&mut self, request: &Acquire) -> Granted {
        let Body::Granted(grant) = self.call(Body::Acquire(request.clone())).await else {
            panic!("trusted task not granted")
        };
        grant
    }
    pub async fn report(
        &mut self,
        grant: &Granted,
        seq: u64,
        up: u64,
        down: u64,
        last: bool,
    ) -> Report {
        let report = Report {
            task: Task {
                scope: grant.allocation.scope,
                kind: grant.kind,
                task_id: grant.task_id,
            },
            sequence: SequenceNumber::new(seq),
            up: ByteCount::new(up),
            down: ByteCount::new(down),
            high: ByteCount::new(up + down),
            final_report: last,
            unknown_up: ByteCount::new(0),
            unknown_down: ByteCount::new(0),
            unknown_high: ByteCount::new(0),
        };
        assert_eq!(
            self.call(Body::Report(report)).await,
            Body::Recorded(report)
        );
        report
    }
    pub async fn settle(&mut self, grant: &Granted, count: u32, up: u64, down: u64) {
        let receipt = Return {
            scope: grant.allocation.scope,
            task_count: count,
            up: ByteCount::new(up),
            down: ByteCount::new(down),
            high: ByteCount::new(up + down),
            unused_high: ByteCount::new(grant.allocation.high_bytes.get() - up - down),
        };
        assert_eq!(
            self.call(Body::Return(receipt)).await,
            Body::Returned(receipt)
        );
    }
}
