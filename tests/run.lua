-- Route parsing tests. No device and no KOReader needed, just `lua tests/run.lua`.
-- The strings below are real `ip` output, add a case whenever a device turns up
-- a shape we did not expect.

package.loaded["datastorage"] = { getFullDataDir = function() return "/tmp" end }
package.loaded["dispatcher"] = { registerAction = function() end }
package.loaded["ui/font"] = {}
package.loaded["ui/widget/infomessage"] = { new = function() return {} end }
package.loaded["ui/uimanager"] = { show = function() end }
package.loaded["ui/widget/container/widgetcontainer"] = { extend = function(_, t) return t end }
package.loaded["logger"] = { dbg = function() end }
package.loaded["gettext"] = function(s) return s end

local root = (arg[0] or ""):match("^(.*)tests[/\\][^/\\]*$") or "./"
local WireGuard = dofile(root .. "main.lua")

local failed = 0

local function route(name, fn, input, want_gw, want_dev)
    local gw, dev = fn(input)
    if gw ~= want_gw or dev ~= want_dev then
        failed = failed + 1
        print(string.format("FAIL %s\n  want gw=%s dev=%s\n  got  gw=%s dev=%s",
            name, tostring(want_gw), tostring(want_dev), tostring(gw), tostring(dev)))
    else
        print("ok   " .. name)
    end
end

local function bool(name, input, want)
    local got = WireGuard._routesEverything(input)
    if got ~= want then
        failed = failed + 1
        print(string.format("FAIL %s\n  want %s, got %s", name, tostring(want), tostring(got)))
    else
        print("ok   " .. name)
    end
end

local default = WireGuard._parseDefaultRoute
local get = WireGuard._parseRouteGet

print("parseDefaultRoute")
route("single gateway", default,
    "default via 192.168.1.1 dev wlan0 proto dhcp src 192.168.1.5 metric 600\n",
    "192.168.1.1", "wlan0")

-- The regression: two separate matches used to return 192.168.1.1 with usb0,
-- a pair that is in no routing table, so the endpoint route was rejected.
route("gateway-less route listed first", default,
    "default dev usb0 scope link\ndefault via 192.168.1.1 dev wlan0 metric 600\n",
    nil, "usb0")

route("two gateways, first wins", default,
    "default via 10.0.0.1 dev eth0\ndefault via 192.168.1.1 dev wlan0\n",
    "10.0.0.1", "eth0")

route("no default route", default, "", nil, nil)
route("nil output", default, nil, nil, nil)

print("\nparseRouteGet")
route("via a gateway", get,
    "8.8.8.8 via 192.168.1.1 dev wlan0 src 192.168.1.5 uid 0 \ncache \n",
    "192.168.1.1", "wlan0")

route("on-link endpoint", get,
    "192.168.1.9 dev wlan0 src 192.168.1.5 uid 0 \ncache \n",
    nil, "wlan0")

route("unreachable", get, "RTNETLINK answers: Network is unreachable\n", nil, nil)
route("nil output", get, nil, nil, nil)

print("\nroutesEverything")
bool("default route tunnel", "AllowedIPs = 0.0.0.0/0, ::/0\n", true)
bool("specific subnets", "AllowedIPs = 10.20.30.0/24, 10.20.99.0/24\n", false)
bool("lowercase key", "allowedips = 0.0.0.0/0\n", true)
bool("ipv6 default only", "AllowedIPs = ::/0\n", true)
bool("two peers, one default", "AllowedIPs = 10.0.0.0/24\nAllowedIPs = 0.0.0.0/0\n", true)
bool("no AllowedIPs", "[Peer]\nEndpoint = vpn.example.com:51820\n", false)

if failed > 0 then
    print("\n" .. failed .. " failed")
    os.exit(1)
end
print("\nall passed")
