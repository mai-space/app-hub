// Paket events verteilt Live-Meldungen (SSE) an angemeldete Geräte.
package events

import "sync"

// Event ist eine Meldung an ein Gerät.
type Event struct {
	Type string // space | keys | family
	App  string // App des Space ("" = für alle Apps, z. B. family)
	Data any
}

// Subscriber empfängt Meldungen für ein Konto.
type Subscriber struct {
	C      chan Event
	userID string
	app    string
}

// Hub hält alle offenen Verbindungen im Speicher.
type Hub struct {
	mu   sync.Mutex
	subs map[string]map[*Subscriber]struct{}
}

// NewHub erzeugt einen leeren Hub.
func NewHub() *Hub { return &Hub{subs: map[string]map[*Subscriber]struct{}{}} }

// Subscribe öffnet eine Verbindung; app "*" empfängt alles.
func (h *Hub) Subscribe(userID, app string) *Subscriber {
	s := &Subscriber{C: make(chan Event, 64), userID: userID, app: app}
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.subs[userID] == nil {
		h.subs[userID] = map[*Subscriber]struct{}{}
	}
	h.subs[userID][s] = struct{}{}
	return s
}

// Unsubscribe schließt eine Verbindung.
func (h *Hub) Unsubscribe(s *Subscriber) {
	h.mu.Lock()
	defer h.mu.Unlock()
	delete(h.subs[s.userID], s)
	if len(h.subs[s.userID]) == 0 {
		delete(h.subs, s.userID)
	}
}

// Publish schickt ein Ereignis an alle Geräte der Konten.
// Volle Puffer verlieren Meldungen – der Client holt ohnehin nach.
func (h *Hub) Publish(userIDs []string, ev Event) {
	h.mu.Lock()
	defer h.mu.Unlock()
	for _, u := range userIDs {
		for s := range h.subs[u] {
			if ev.App != "" && s.app != "*" && s.app != ev.App && ev.App != "hub" {
				continue
			}
			select {
			case s.C <- ev:
			default:
			}
		}
	}
}
