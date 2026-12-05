package controller

import (
	"github.com/gin-gonic/gin"

	"github.com/mhsanaei/3x-ui/v3/internal/web/service"
)

func (a *ClientController) getBandwidth(c *gin.Context) {
	settings, err := (service.ClientBandwidthService{}).Get(c.Request.Context(), a.bandwidth, c.Param("email"))
	jsonObj(c, settings, err)
}

func (a *ClientController) setBandwidth(c *gin.Context) {
	policy, err := service.DecodeClientBandwidthPolicy(c.Request.Body)
	if err != nil {
		jsonObj(c, nil, err)
		return
	}
	settings, err := (service.ClientBandwidthService{}).Save(c.Request.Context(), a.bandwidth, c.Param("email"), policy)
	jsonObj(c, settings, err)
}

func (a *ClientController) pruneBandwidthNode(c *gin.Context) {
	request, err := service.DecodeClientBandwidthPrune(c.Request.Body)
	if err != nil {
		jsonObj(c, nil, err)
		return
	}
	removed, err := (service.ClientBandwidthService{}).PruneNodeCap(c.Request.Context(), a.bandwidth, c.Param("email"), request)
	jsonObj(c, gin.H{"removed": removed}, err)
}
