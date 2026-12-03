package dataplane

import (
	"testing"
	"unsafe"
)

func TestGeneratedABISizes(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name string
		got  uintptr
		want uintptr
	}{
		{name: "client key", got: unsafe.Sizeof(mupClientKeyV1{}), want: 16},
		{name: "client config", got: unsafe.Sizeof(mupClientConfigV1{}), want: 16},
		{name: "path group", got: unsafe.Sizeof(mupPathGroupV1{}), want: 8},
		{name: "server config", got: unsafe.Sizeof(mupServerConfigV1{}), want: 16},
		{name: "server route key", got: unsafe.Sizeof(mupServerRouteKeyV1{}), want: 24},
		{name: "server route value", got: unsafe.Sizeof(mupServerRouteValueV1{}), want: 40},
		{name: "registered path key", got: unsafe.Sizeof(mupRegisteredPathKeyV1{}), want: 12},
		{name: "server reverse value", got: unsafe.Sizeof(mupServerReverseValueV1{}), want: 64},
		{name: "registered path value", got: unsafe.Sizeof(mupRegisteredPathValueV1{}), want: 40},
		{name: "down group key", got: unsafe.Sizeof(mupDownGroupKeyV1{}), want: 24},
		{name: "down group value", got: unsafe.Sizeof(mupDownGroupV1{}), want: 16},
		{name: "down path value", got: unsafe.Sizeof(mupDownPathV1{}), want: 96},
		{name: "path source range", got: unsafe.Sizeof(mupPathSrcV1{}), want: 4},
		{name: "path counter key", got: unsafe.Sizeof(mupPathCounterKeyV1{}), want: 24},
		{name: "path counter value", got: unsafe.Sizeof(mupPathCounterV1{}), want: 16},
		{name: "path config", got: unsafe.Sizeof(mupPathConfigV1{}), want: 24},
		{name: "rate bucket", got: unsafe.Sizeof(mupRateBucketV1{}), want: 24},
		{name: "rate bucket key", got: unsafe.Sizeof(mupRateBucketKeyV1{}), want: 24},
		{name: "flowlet", got: unsafe.Sizeof(mupFlowletV1{}), want: 16},
		{name: "ingress reflect flowlet key", got: unsafe.Sizeof(mupUpFlowletKeyV1{}), want: 8},
		{name: "reflector flowlet key", got: unsafe.Sizeof(mupReflectorFlowletKeyV1{}), want: 24},
		{name: "router key", got: unsafe.Sizeof(mupRouterKeyV1{}), want: 40},
		{name: "router bridge", got: unsafe.Sizeof(mupRouterBridgeV1{}), want: 20},
		{name: "router bridge key", got: unsafe.Sizeof(mupRouterBridgeKeyV1{}), want: 8},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if tt.got != tt.want {
				t.Fatalf("size = %d, want %d", tt.got, tt.want)
			}
		})
	}
}
