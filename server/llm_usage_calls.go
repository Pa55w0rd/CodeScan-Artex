package server

import "net/http"

// This task-path endpoint goes through the same read-access guard as goals and
// coverage. It exposes timing/metering only, never prompts, responses or keys.
func (s *Server) taskLLMCalls(w http.ResponseWriter, r *http.Request) {
	t, ok := s.m.Task(r.PathValue("id"))
	if !ok {
		writeErr(w, http.StatusNotFound, "task not found")
		return
	}
	page, err := s.m.pg.LLMCallsForTask(t.ID, atoiDefault(r.URL.Query().Get("page"), 0), atoiDefault(r.URL.Query().Get("size"), 20))
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, page)
}
