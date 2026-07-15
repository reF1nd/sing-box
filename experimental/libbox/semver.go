package libbox

import "github.com/sagernet/sing-box/common/badversion"

func CompareSemver(left string, right string) bool {
	return badversion.CompareSemver(left, right)
}
