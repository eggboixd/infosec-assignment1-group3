package pdfsignui

import "github.com/gin-gonic/gin"

// RegisterRoutes mounts protected PDF signing and verification routes.
func (h *Handler) RegisterRoutes(_, protected *gin.RouterGroup) {
	protected.POST("/files/:id/sign", h.sign)
	protected.GET("/files/:id/verify", h.verifyFile)
	protected.GET("/pdf/verify", h.verifyPage)
	protected.POST("/pdf/verify", h.verifyUpload)
}
