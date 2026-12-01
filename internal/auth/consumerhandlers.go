package auth

import (
	"AuthAPI/main/internal/models"
	"encoding/json"
	"net/http"
)

var MasterTenantID = "00000000-0000-0000-0000-000000000002"
var MasterTenantName = "internal"

type ConsumerSignupPacket struct {
	Name       string `json:"company_name"` // companyname
	TenantName string `json:"tenant_slug"`  // essentially a slug
	URL        string `json:"url"`          // standard URL key
	Email      string `json:"email"`        // standard email key
}

func ConsumerSignupHandler(s *Service) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {

		var req models.Tenant
		var reqDec ConsumerSignupPacket

		decoder := json.NewDecoder(r.Body)
		decoder.DisallowUnknownFields()

		if err := decoder.Decode(&reqDec); err != nil {
			writeJSON(w, http.StatusBadRequest, ErrorResponse{
				Error: err.Error(),
			})
		}

		if err := validateEmail(reqDec.Email); err != nil {
			writeJSON(w, http.StatusBadRequest, ErrorResponse{
				Error: err.Error(),
			})
			return
		}

		if reqDec.Name == "" {
			writeJSON(w, http.StatusBadRequest, ErrorResponse{
				Error: "Empty Name",
			})
			return
		}

		tenant, success := TenantFromContext(r.Context())
		if !success {
			writeJSON(w, http.StatusBadRequest, ErrorResponse{
				Error: "no tenant header",
			})
			return
		}

		if tenant.Name != MasterTenantName {
			writeJSON(w, http.StatusBadRequest, ErrorResponse{
				Error: "Invalid Tenant",
			})
			return
		}

		err := s.ConsumerSignup(r.Context(), req)
		if err != nil {
			writeJSON(w, http.StatusBadRequest, ErrorResponse{
				Error: err.Error(),
			})
			return
		}

	}
}
