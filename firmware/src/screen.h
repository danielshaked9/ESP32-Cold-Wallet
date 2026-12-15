// 128x64 SSD1306 OLED on SDA=21, SCL=22. Rows 0-15 are orange (title), 16-63 blue (body).
// Only public information is ever drawn here.
#pragma once
#include <Arduino.h>
#include <U8g2lib.h>
#include <Wire.h>
#include <vector>

static U8G2_SSD1306_128X64_NONAME_F_HW_I2C oled(U8G2_R0, U8X8_PIN_NONE);
const unsigned LINE_CHARS = 21, PAGE_LINES = 5;

static bool screenReady = false;

static bool screenAnswers() {
  Wire.beginTransmission(0x3C);
  return Wire.endTransmission() == 0;
}

static void screenBegin() {
  Wire.begin(21, 22);
  oled.setBusClock(400000);
  screenReady = screenAnswers();
  if (screenReady) oled.begin();
  Serial.println(screenReady ? "screen: ok" : "screen: NOT FOUND at 0x3C, check the wiring");
}

// Breaks text into screen lines. Nothing is ever cut off.
static std::vector<String> screenWrap(const String &text) {
  std::vector<String> lines;
  int start = 0;
  while (start <= (int)text.length()) {
    int end = text.indexOf('\n', start);
    if (end < 0) end = text.length();
    String part = text.substring(start, end);
    part.trim();
    for (unsigned i = 0; i < part.length(); i += LINE_CHARS) lines.push_back(part.substring(i, i + LINE_CHARS));
    start = end + 1;
  }
  return lines;
}

static unsigned screenPages(const std::vector<String> &lines) {
  return lines.empty() ? 1 : (lines.size() + PAGE_LINES - 1) / PAGE_LINES;
}

static void screenPage(const String &title, const std::vector<String> &lines, unsigned page) {
  // a missing screen must not stall the wallet with bus timeouts
  if (!screenAnswers()) { screenReady = false; return; }
  if (!screenReady) { oled.begin(); screenReady = true; }  // plugged back in
  oled.clearBuffer();
  oled.setFont(u8g2_font_7x14B_tr);
  int x = (128 - (int)oled.getStrWidth(title.c_str())) / 2;
  oled.drawStr(x > 0 ? x : 0, 13, title.c_str());
  oled.setFont(u8g2_font_6x10_tr);
  for (unsigned i = 0; i < PAGE_LINES && page * PAGE_LINES + i < lines.size(); i++)
    oled.drawStr(0, 25 + 9 * i, lines[page * PAGE_LINES + i].c_str());
  oled.sendBuffer();
}

static void screenShow(const String &title, const String &body) { screenPage(title, screenWrap(body), 0); }
