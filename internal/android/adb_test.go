package android

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/solwhalelabs/phone-scanner-desktop/internal/indicators"
)

type mockRunner struct {
	adbFound bool
	outputs  map[string]string
}

func (m mockRunner) LookPath(file string) (string, error) {
	if !m.adbFound {
		return "", errors.New("not found")
	}
	return "/usr/bin/adb", nil
}

func (m mockRunner) Run(_ context.Context, _ string, args ...string) (string, error) {
	key := strings.Join(args, " ")
	if out, ok := m.outputs[key]; ok {
		return out, nil
	}
	return "", nil
}

func TestScanADBNotInstalled(t *testing.T) {
	idx, err := indicators.LoadStalkerwareIndex()
	if err != nil {
		t.Fatal(err)
	}
	rep := ScanADB(context.Background(), mockRunner{adbFound: false}, idx)
	if rep.Status != "unavailable" {
		t.Fatalf("expected unavailable, got %s", rep.Status)
	}
}

func TestScanADBUnauthorisedDevice(t *testing.T) {
	idx, _ := indicators.LoadStalkerwareIndex()
	runner := mockRunner{
		adbFound: true,
		outputs: map[string]string{
			"devices -l": "List of devices attached\nR58M1234567 unauthorized usb:1-1\n",
		},
	}
	rep := ScanADB(context.Background(), runner, idx)
	if rep.Status != "unauthorised" {
		t.Fatalf("expected unauthorised, got %s", rep.Status)
	}
}

func TestScanADBFlagsSideloadedAndStalkerware(t *testing.T) {
	idx, err := indicators.LoadStalkerwareIndex()
	if err != nil {
		t.Fatal(err)
	}
	if len(idx.Meta.Packages) != 614 {
		t.Fatalf("expected 614 verbatim AssoEchap stalkerware packages, got %d", len(idx.Meta.Packages))
	}

	runner := mockRunner{
		adbFound: true,
		outputs: map[string]string{
			"devices -l": "List of devices attached\nPIXEL8001 device usb:1-1 product:shiba\n",
			"-s PIXEL8001 shell pm list packages -f -i": strings.Join([]string{
				"package:/system/priv-app/SystemUI/SystemUI.apk=com.android.systemui  installer=null",
				"package:/data/app/~~1==/org.signal.app/base.apk=org.signal.app  installer=com.android.vending",
				"package:/data/app/~~2==/com.sideload.helper/base.apk=com.sideload.helper  installer=null",
				"package:/data/app/~~3==/com.thetruth/base.apk=com.thetruth  installer=com.google.android.packageinstaller",
			}, "\n"),
			"-s PIXEL8001 shell settings get secure enabled_accessibility_services": "com.sideload.helper/.AccService",
			"-s PIXEL8001 shell dumpsys device_policy":                              "  AdminInfo{ComponentInfo{com.sideload.helper/.AdminReceiver}}",
			"-s PIXEL8001 shell dumpsys package org.signal.app":                     "      android.permission.INTERNET: granted=true\n",
			"-s PIXEL8001 shell dumpsys package com.sideload.helper": strings.Join([]string{
				"      android.permission.READ_SMS: granted=true",
				"      android.permission.SYSTEM_ALERT_WINDOW: granted=true",
				"      android.permission.RECORD_AUDIO: granted=false",
			}, "\n"),
			"-s PIXEL8001 shell dumpsys package com.thetruth": "      android.permission.READ_CALL_LOG: granted=true\n",
		},
	}

	rep := ScanADB(context.Background(), runner, idx)
	if rep.Status != "matches" {
		t.Fatalf("expected status=matches, got %s (%s)", rep.Status, rep.Message)
	}
	if rep.TotalPackages != 4 || rep.UserPackages != 3 || rep.SideloadedCount != 2 {
		t.Fatalf("unexpected counts: total=%d user=%d sideloaded=%d", rep.TotalPackages, rep.UserPackages, rep.SideloadedCount)
	}
	if len(rep.Alerts) != 2 {
		t.Fatalf("expected 2 alerts, got %+v", rep.Alerts)
	}

	foundStalker := false
	foundCombo := false
	for _, a := range rep.Alerts {
		if a.Package == "com.thetruth" && a.StalkerwareMatch == "TheTruthSpy" && a.Severity == "high" {
			foundStalker = true
		}
		if a.Package == "com.sideload.helper" && a.Accessibility && a.DeviceAdmin && a.Severity == "high" {
			foundCombo = true
		}
	}
	if !foundStalker || !foundCombo {
		t.Fatalf("missing expected alerts: stalker=%v combo=%v alerts=%+v", foundStalker, foundCombo, rep.Alerts)
	}
}
