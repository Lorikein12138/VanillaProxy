package job

import (
	"errors"
	"fmt"
	"slices"
	"strconv"
	"testing"
	"time"

	"github.com/mhsanaei/3x-ui/v3/internal/amneziawg"
	"github.com/mhsanaei/3x-ui/v3/internal/amneziawgkern"
	"github.com/mhsanaei/3x-ui/v3/internal/amneziawgnet"
	"github.com/mhsanaei/3x-ui/v3/internal/database"
	"github.com/mhsanaei/3x-ui/v3/internal/database/model"
	"github.com/mhsanaei/3x-ui/v3/internal/web/service"
	"github.com/mhsanaei/3x-ui/v3/internal/xray"
)

type kernelTrafficTestManager struct {
	id    int
	state amneziawgkern.TrafficInterfaceState
}

func (m *kernelTrafficTestManager) ManagedIDs() []int { return []int{m.id} }

func (m *kernelTrafficTestManager) TrafficStateFor(int) (amneziawgkern.TrafficInterfaceState, bool) {
	return m.state, true
}

func (m *kernelTrafficTestManager) PrimeAdoptedTrafficBaseline(_ int, generation uint64, stats []amneziawgkern.PeerStat, collector *amneziawgkern.Collector) bool {
	if !m.state.Adopted || m.state.Generation != generation {
		return false
	}
	collector.Prime(m.state.Name, stats)
	m.state.Adopted = false
	return true
}

func TestKernelTrafficJobDoesNotRechargeAfterAdoptingInterface(t *testing.T) {
	setupIntegrationDB(t)
	db := database.GetDB()
	inbound := &model.Inbound{
		UserId: 1, Tag: "kernel-restart", Enable: true, Port: 45201,
		Protocol: model.AmneziaWG, Settings: `{"clients":[]}`,
	}
	if err := db.Create(inbound).Error; err != nil {
		t.Fatalf("create inbound: %v", err)
	}
	const email = "kernel-restart@example.test"
	if err := db.Create(&xray.ClientTraffic{InboundId: inbound.Id, Email: email, Enable: true}).Error; err != nil {
		t.Fatalf("create client traffic: %v", err)
	}

	const (
		iface     = "awg-restart"
		publicKey = "peer-public-key"
	)
	desired := []amneziawgkern.Desired{{Instance: amneziawg.Instance{
		Id: inbound.Id, Peers: []amneziawg.Peer{{Email: email, PublicKey: publicKey}},
	}}}
	firstCollector := amneziawgkern.NewCollector()
	firstManager := &kernelTrafficTestManager{id: inbound.Id, state: amneziawgkern.TrafficInterfaceState{Name: iface, Generation: 1}}
	current := []amneziawgkern.PeerStat{{PublicKey: publicKey, RxBytes: 100, TxBytes: 200}}
	collect := func(manager *kernelTrafficTestManager, collector *amneziawgkern.Collector, dump kernelTrafficDumper) {
		t.Helper()
		collectKernelTrafficWith(&service.InboundService{}, desired, manager, collector, &unsavedUsage{}, dump)
	}
	collect(firstManager, firstCollector, func(string) ([]amneziawgkern.PeerStat, error) { return current, nil })

	// The panel restarts while the kernel interface keeps its cumulative counters.
	restartedCollector := amneziawgkern.NewCollector()
	restartedManager := &kernelTrafficTestManager{id: inbound.Id, state: amneziawgkern.TrafficInterfaceState{
		Name: iface, Generation: 2, Adopted: true,
	}}
	collect(restartedManager, restartedCollector, func(string) ([]amneziawgkern.PeerStat, error) {
		return nil, errors.New("temporary dump error")
	})
	collect(restartedManager, restartedCollector, func(string) ([]amneziawgkern.PeerStat, error) { return nil, nil })
	if !restartedManager.state.Adopted {
		t.Fatal("failed and empty dumps consumed the adopted baseline")
	}
	current = []amneziawgkern.PeerStat{{PublicKey: publicKey, RxBytes: 125, TxBytes: 250}}
	collect(restartedManager, restartedCollector, func(string) ([]amneziawgkern.PeerStat, error) { return current, nil })
	var afterBaseline xray.ClientTraffic
	if err := db.Where("email = ?", email).First(&afterBaseline).Error; err != nil {
		t.Fatalf("reload traffic after baseline: %v", err)
	}
	if afterBaseline.Up != 100 || afterBaseline.Down != 200 {
		t.Fatalf("first adopted dump charged traffic: up %d down %d, want unchanged 100/200", afterBaseline.Up, afterBaseline.Down)
	}
	if restartedManager.state.Adopted {
		t.Fatal("successful nonempty dump did not consume the adopted baseline")
	}
	current = []amneziawgkern.PeerStat{{PublicKey: publicKey, RxBytes: 150, TxBytes: 300}}
	collect(restartedManager, restartedCollector, func(string) ([]amneziawgkern.PeerStat, error) { return current, nil })

	var got xray.ClientTraffic
	if err := db.Where("email = ?", email).First(&got).Error; err != nil {
		t.Fatalf("reload client traffic: %v", err)
	}
	if got.Up != 125 || got.Down != 250 {
		t.Fatalf("usage after adopted-interface restart = up %d down %d, want 125/250 (100/200 before restart plus 25/50 after the baseline)", got.Up, got.Down)
	}

	const newEmail = "kernel-new-peer@example.test"
	if err := db.Create(&xray.ClientTraffic{InboundId: inbound.Id, Email: newEmail, Enable: true}).Error; err != nil {
		t.Fatalf("create new peer traffic: %v", err)
	}
	const newPublicKey = "new-peer-public-key"
	desired[0].Instance.Peers = append(desired[0].Instance.Peers, amneziawg.Peer{Email: newEmail, PublicKey: newPublicKey})
	current = []amneziawgkern.PeerStat{
		{PublicKey: publicKey, RxBytes: 150, TxBytes: 300},
		{PublicKey: newPublicKey, RxBytes: 7, TxBytes: 9},
	}
	collect(restartedManager, restartedCollector, func(string) ([]amneziawgkern.PeerStat, error) { return current, nil })
	var newPeerTraffic xray.ClientTraffic
	if err := db.Where("email = ?", newEmail).First(&newPeerTraffic).Error; err != nil {
		t.Fatalf("reload new peer traffic: %v", err)
	}
	if newPeerTraffic.Up != 7 || newPeerTraffic.Down != 9 {
		t.Fatalf("new peer first counters = up %d down %d, want 7/9", newPeerTraffic.Up, newPeerTraffic.Down)
	}
}

func TestKernelTrafficRetryPreservesLedgerIdentity(t *testing.T) {
	setupIntegrationDB(t)
	db := database.GetDB()
	inbound := &model.Inbound{
		UserId: 1, Tag: "kernel-retry", Enable: true, Port: 45202,
		Protocol: model.AmneziaWG, Settings: `{"clients":[]}`,
	}
	if err := db.Create(inbound).Error; err != nil {
		t.Fatal(err)
	}

	const email = "reused@example.test"
	old := &xray.ClientTraffic{Id: 101, InboundId: inbound.Id, Email: email, Enable: true}
	if err := db.Create(old).Error; err != nil {
		t.Fatal(err)
	}
	if err := db.Exec(`CREATE TRIGGER reject_usage BEFORE UPDATE ON client_traffics
		BEGIN SELECT RAISE(ABORT, 'temporary accounting failure'); END`).Error; err != nil {
		t.Fatal(err)
	}

	usage := &unsavedUsage{}
	inboundService := &service.InboundService{}
	sample := func(ledgerID int, up, down int64) []*xray.ClientTraffic {
		return []*xray.ClientTraffic{{
			InboundId: inbound.Id, Email: email, AWGTrafficID: ledgerID,
			Up: up, Down: down,
		}}
	}
	if _, _, err := usage.submit(inboundService, nil, sample(old.Id, 100, 200)); err == nil {
		t.Fatal("expected the first accounting write to fail")
	}
	if err := db.Exec("DROP TRIGGER reject_usage").Error; err != nil {
		t.Fatal(err)
	}
	if err := db.Delete(old).Error; err != nil {
		t.Fatal(err)
	}
	replacement := &xray.ClientTraffic{Id: 102, InboundId: inbound.Id, Email: email, Enable: true}
	if err := db.Create(replacement).Error; err != nil {
		t.Fatal(err)
	}
	if _, _, err := usage.submit(inboundService, nil, sample(replacement.Id, 7, 9)); err != nil {
		t.Fatal(err)
	}
	if err := db.First(replacement, replacement.Id).Error; err != nil {
		t.Fatal(err)
	}
	if replacement.Up != 7 || replacement.Down != 9 {
		t.Fatalf("replacement received %d/%d, want only its own 7/9", replacement.Up, replacement.Down)
	}
}

// TestKernelTrafficChargesPeersLeavingTheDesiredSet: reconcile removes a
// disabled peer or inbound from the kernel, so its last counters are read first.
func TestKernelTrafficChargesPeersLeavingTheDesiredSet(t *testing.T) {
	cases := map[string]func(id int) []amneziawgkern.Desired{
		"peer disabled": func(id int) []amneziawgkern.Desired {
			return []amneziawgkern.Desired{{Instance: amneziawg.Instance{Id: id}}}
		},
		"inbound removed": func(int) []amneziawgkern.Desired { return nil },
	}
	port := 45210
	for name, nextDesired := range cases {
		t.Run(name, func(t *testing.T) {
			setupIntegrationDB(t)
			db := database.GetDB()
			port++
			inbound := &model.Inbound{
				UserId: 1, Tag: "kernel-leaving-" + strconv.Itoa(port), Enable: true, Port: port,
				Protocol: model.AmneziaWG, Settings: `{"clients":[]}`,
			}
			if err := db.Create(inbound).Error; err != nil {
				t.Fatalf("create inbound: %v", err)
			}
			const email = "kernel-leaving@example.test"
			if err := db.Create(&xray.ClientTraffic{InboundId: inbound.Id, Email: email, Enable: true}).Error; err != nil {
				t.Fatalf("create client traffic: %v", err)
			}
			const publicKey = "leaving-peer-key"
			manager := &kernelTrafficTestManager{id: inbound.Id, state: amneziawgkern.TrafficInterfaceState{Name: "xui-awg-leaving", Generation: 1}}
			collector := amneziawgkern.NewCollector()
			dump := func(rx, tx int64) kernelTrafficDumper {
				return func(string) ([]amneziawgkern.PeerStat, error) {
					return []amneziawgkern.PeerStat{{PublicKey: publicKey, RxBytes: rx, TxBytes: tx}}, nil
				}
			}
			first := []amneziawgkern.Desired{{Instance: amneziawg.Instance{
				Id: inbound.Id, Peers: []amneziawg.Peer{{Email: email, PublicKey: publicKey}},
			}}}
			collectKernelTrafficWith(&service.InboundService{}, first, manager, collector, &unsavedUsage{}, dump(100, 200))
			collectKernelTrafficWith(&service.InboundService{}, nextDesired(inbound.Id), manager, collector, &unsavedUsage{}, dump(150, 260))

			var got xray.ClientTraffic
			if err := db.Where("email = ?", email).First(&got).Error; err != nil {
				t.Fatalf("reload traffic: %v", err)
			}
			if got.Up != 150 || got.Down != 260 {
				t.Fatalf("traffic = up %d down %d, want 150/260 including the final 50/60", got.Up, got.Down)
			}
		})
	}
}

type transitionEmbeddedManager struct {
	removed []int
	started []int
}

func (m *transitionEmbeddedManager) Remove(id int) { m.removed = append(m.removed, id) }
func (m *transitionEmbeddedManager) Reconcile(desired []amneziawgnet.Desired) {
	m.started = m.started[:0]
	for _, d := range desired {
		m.started = append(m.started, d.Instance.Id)
	}
}

type transitionKernelManager struct {
	id          int
	running     bool
	failRemoval bool
}

func (m *transitionKernelManager) Reconcile(desired []amneziawgkern.Desired) {
	wanted := false
	for _, d := range desired {
		if d.Instance.Id == m.id {
			wanted = true
		}
	}
	if wanted {
		m.running = true
		return
	}
	if m.running && m.failRemoval {
		m.failRemoval = false
		return
	}
	m.running = false
}

func (m *transitionKernelManager) Running(id int) bool { return id == m.id && m.running }

func TestKernelToEmbeddedWaitsForKernelTeardownRetry(t *testing.T) {
	const id = 91
	embedded := []amneziawgnet.Desired{{Instance: amneziawg.Instance{Id: id}}}
	kernel := &transitionKernelManager{id: id, running: true, failRemoval: true}
	embeddedManager := &transitionEmbeddedManager{}

	reconcileAmneziaWGDatapaths(embedded, nil, embeddedManager, kernel)
	if len(embeddedManager.started) != 0 {
		t.Fatalf("embedded reconcile started inbound %d while kernel teardown was still pending", embeddedManager.started[0])
	}
	if !kernel.running {
		t.Fatal("first reconcile should retain the kernel interface after its simulated teardown failure")
	}

	reconcileAmneziaWGDatapaths(embedded, nil, embeddedManager, kernel)
	if kernel.running {
		t.Fatal("second reconcile should complete the kernel teardown")
	}
	if len(embeddedManager.started) != 1 || embeddedManager.started[0] != id {
		t.Fatalf("embedded reconcile after teardown = %v, want inbound %d", embeddedManager.started, id)
	}
}

type testBandwidthKernelApply func([]amneziawgkern.Desired) error

func (f testBandwidthKernelApply) ReconcileBandwidth(desired []amneziawgkern.Desired) error {
	return f(desired)
}

func TestBandwidthKernelApplyReleasesEmbeddedAndReportsStartupFailure(t *testing.T) {
	const id = 92
	desired := []amneziawgkern.Desired{{Instance: amneziawg.Instance{Id: id, KernelMode: true}}}
	embedded := &transitionEmbeddedManager{}
	failure := errors.New("unavailable kernel gate")
	kernel := testBandwidthKernelApply(func(got []amneziawgkern.Desired) error {
		if len(embedded.removed) != 1 || embedded.removed[0] != id {
			t.Fatalf("embedded datapath was not stopped before kernel start: %v", embedded.removed)
		}
		if len(got) != 1 || got[0].Instance.Id != id {
			t.Fatalf("kernel received %v, want inbound %d", got, id)
		}
		return failure
	})
	if err := reconcileBandwidthKernel(desired, embedded, kernel); !errors.Is(err, failure) {
		t.Fatalf("startup failure was lost: %v", err)
	}
}

func TestBandwidthKernelTrafficUsesInstalledPeerBeforeRemovalOrRename(t *testing.T) {
	const (
		id         = 93
		iface      = "xui-awg93"
		publicKey  = "peer-key"
		oldAccount = "old@example.test"
		newAccount = "new@example.test"
	)
	for _, desired := range [][]amneziawgkern.Desired{
		nil,
		{{Instance: amneziawg.Instance{Id: id, Peers: []amneziawg.Peer{{PublicKey: publicKey, Email: newAccount}}}}},
	} {
		collector := amneziawgkern.NewCollector()
		manager := &kernelTrafficTestManager{id: id, state: amneziawgkern.TrafficInterfaceState{
			Name: iface, Generation: 1, PeerEmails: map[string]string{publicKey: oldAccount},
			PeerTrafficIDs: map[string]int{publicKey: 71},
		}}
		current := []amneziawgkern.PeerStat{{PublicKey: publicKey, RxBytes: 120, TxBytes: 50}}
		dump := func(string) ([]amneziawgkern.PeerStat, error) { return current, nil }
		// No previous cron tick or cached email. The installed generation owns
		// these bytes even if the database's desired set has already changed.
		traffic := readKernelTraffic(desired, manager, collector, dump)
		if len(traffic) != 1 || traffic[0].Email != oldAccount || traffic[0].AWGTrafficID != 71 || traffic[0].Up != 120 || traffic[0].Down != 50 {
			t.Fatalf("last traffic attributed to the wrong peer: %v", traffic)
		}
		if repeated := readKernelTraffic(nil, manager, collector, dump); len(repeated) != 0 {
			t.Fatal("the same sample was billed twice")
		}
		// Teardown forgets the old counters. A same-name replacement starts
		// with a new generation and the metadata that was actually installed.
		collector.Forget(iface)
		manager.state.Generation++
		manager.state.PeerEmails = map[string]string{publicKey: newAccount}
		manager.state.PeerTrafficIDs = map[string]int{publicKey: 72}
		current[0].RxBytes, current[0].TxBytes = 12, 5
		replaced := readKernelTraffic(nil, manager, collector, dump)
		if len(replaced) != 1 || replaced[0].Email != newAccount || replaced[0].AWGTrafficID != 72 || replaced[0].Up != 12 || replaced[0].Down != 5 {
			t.Fatalf("new generation inherited old state: %v", replaced)
		}
		current[0].RxBytes += 10
		delete(manager.state.PeerTrafficIDs, publicKey)
		if unbound := readKernelTraffic(nil, manager, collector, dump); len(unbound) != 0 {
			t.Fatalf("managed peer without a ledger ID was billed by email: %v", unbound)
		}
	}
}

// kernelPeer is one AmneziaWG inbound of the kernel datapath with a single client, read by the traffic job.
func kernelPeer(t *testing.T, inbound *model.Inbound, email string) (read func(received, sent int64)) {
	t.Helper()
	setupIntegrationDB(t)
	db := database.GetDB()
	if err := db.Create(inbound).Error; err != nil {
		t.Fatal(err)
	}
	if err := db.Create(&xray.ClientTraffic{InboundId: inbound.Id, Email: email, Enable: true}).Error; err != nil {
		t.Fatal(err)
	}
	desired := []amneziawgkern.Desired{{Instance: amneziawg.Instance{
		Id: inbound.Id, Tag: inbound.Tag, Peers: []amneziawg.Peer{{Email: email, PublicKey: "k"}},
	}}}
	manager := &kernelTrafficTestManager{id: inbound.Id, state: amneziawgkern.TrafficInterfaceState{Name: "awg", Generation: 1}}
	collector, unsaved := amneziawgkern.NewCollector(), &unsavedUsage{}
	return func(received, sent int64) {
		t.Helper()
		collectKernelTrafficWith(&service.InboundService{}, desired, manager, collector, unsaved, func(string) ([]amneziawgkern.PeerStat, error) {
			return []amneziawgkern.PeerStat{{PublicKey: "k", RxBytes: received, TxBytes: sent, LatestHandshake: time.Now().Unix()}}, nil
		})
	}
}

// The interface counts on while the database is locked, and the next reading only holds what is new since.
func TestKernelTrafficSurvivesAFailedWrite(t *testing.T) {
	read := kernelPeer(t, &model.Inbound{UserId: 1, Tag: "awg", Enable: true, Port: 45302, Protocol: model.AmneziaWG, Settings: `{"clients":[]}`}, "a@x")
	db := database.GetDB()
	read(100, 10)
	if err := db.Exec(`CREATE TRIGGER busy BEFORE UPDATE ON client_traffics BEGIN SELECT RAISE(ABORT, 'database is locked'); END`).Error; err != nil {
		t.Fatal(err)
	}
	read(4000, 400)
	read(5000, 500)
	if err := db.Exec(`DROP TRIGGER busy`).Error; err != nil {
		t.Fatal(err)
	}
	read(5000, 500)
	read(5010, 501)
	var got xray.ClientTraffic
	if err := db.Where("email = ?", "a@x").Take(&got).Error; err != nil {
		t.Fatal(err)
	}
	if got.Up != 5010 || got.Down != 501 {
		t.Fatalf("the panel counts %d/%d, want the peer's 5010/501", got.Up, got.Down)
	}
}

// What a peer carried before a restore belongs to the data that was replaced.
func TestKernelTrafficOfAReplacedDatabaseIsDropped(t *testing.T) {
	read := kernelPeer(t, &model.Inbound{UserId: 1, Tag: "awg", Enable: true, Port: 45303, Protocol: model.AmneziaWG, Settings: `{"clients":[]}`}, "a@x")
	db := database.GetDB()
	read(100, 10)
	if err := db.Exec(`CREATE TRIGGER busy BEFORE UPDATE ON client_traffics BEGIN SELECT RAISE(ABORT, 'database is locked'); END`).Error; err != nil {
		t.Fatal(err)
	}
	read(4000, 400)
	if err := db.Exec(`DROP TRIGGER busy`).Error; err != nil {
		t.Fatal(err)
	}
	if err := db.Exec(`UPDATE client_traffics SET up = 7, down = 7`).Error; err != nil {
		t.Fatal(err)
	}
	database.MarkRestored()
	read(4005, 401)
	var got xray.ClientTraffic
	if err := db.Where("email = ?", "a@x").Take(&got).Error; err != nil {
		t.Fatal(err)
	}
	if got.Up != 12 || got.Down != 8 {
		t.Fatalf("the restored client has %d/%d, want its own 7/7 and what came since", got.Up, got.Down)
	}
}

// Nothing but this job sees what a kernel interface carries: its inbound showed no usage, and a data cap
// on it never applied.
func TestKernelInboundCountsItsTrafficAndStopsAtItsCap(t *testing.T) {
	inbound := &model.Inbound{UserId: 1, Tag: "awg-capped", Enable: true, Port: 45301, Total: 5000, Protocol: model.AmneziaWG, Settings: `{"clients":[]}`}
	read := kernelPeer(t, inbound, "a@x")
	check := func(up, down int64, enabled bool) {
		t.Helper()
		var got model.Inbound
		if err := database.GetDB().Take(&got, inbound.Id).Error; err != nil {
			t.Fatal(err)
		}
		if got.Up != up || got.Down != down || got.Enable != enabled {
			t.Fatalf("inbound counts %d/%d, enabled=%t; want %d/%d, %t", got.Up, got.Down, got.Enable, up, down, enabled)
		}
	}
	read(1000, 2000)
	check(1000, 2000, true)
	read(1500, 4000)
	check(1500, 4000, false)
}

// The panel managing a node shows who is connected there from what the node reports, and the node's own list
// had these clients while its reports did not.
func TestKernelPeersAreOnlineInTheNodesReports(t *testing.T) {
	const email = "a@x"
	read := kernelPeer(t, &model.Inbound{UserId: 1, Tag: "awg", Enable: true, Port: 45303, Protocol: model.AmneziaWG, Settings: `{"clients":[]}`}, email)
	guid, err := (&service.SettingService{}).GetPanelGuid()
	if err != nil {
		t.Fatal(err)
	}
	svc := &service.InboundService{}
	for _, coreRuns := range []bool{true, false} {
		t.Run(fmt.Sprintf("core running=%t", coreRuns), func(t *testing.T) {
			process := xray.NewTestProcess(nil, "")
			t.Cleanup(service.SetXrayProcessForTest(process))
			if coreRuns {
				process.RecordXrayOnlineSample([]string{"b@x"}, []string{"other"}, time.Now().UnixMilli(), 20_000)
			}
			read(100, 100)
			if tree := svc.GetOnlineClientsByGuid(); !slices.Contains(tree[guid], email) {
				t.Errorf("the traffic snapshot lists %v as online", tree[guid])
			}
			if host := svc.HeartbeatOnlineReport(guid, time.Now()).Hosts[guid]; !slices.Contains(host.Emails, email) || !slices.Contains(host.Active, "awg") {
				t.Errorf("the heartbeat lists %v as online on %v", host.Emails, host.Active)
			}
		})
	}
}
