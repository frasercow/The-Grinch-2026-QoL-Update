"""Make the new video page for data\\menu.men. Usage: build_video_menu_men.py <menu.men (as uploaded)> <out menu.men>
The uploaded copy had its accented characters turned into U+FFFD, so they are restored from the known words and the
file is written as Windows-1252 with CRLF line ends (what the game expects).
"""
import sys, re
src = open(sys.argv[1], "rb").read().decode("utf-8")
FIX = [("Acci�n", "Acción"), ("Zur�ck", "Zurück"), ("Cam�ra", "Caméra"), ("C�mara", "Cámara"),
       ("Contr�les", "Contrôles"), ("L�schen", "Löschen"), ("Espa�ol", "Español"),
       ("�lev�", "Élevé"), ("d�tail", "détail"), ("M�sica", "Música"),
       ("R�solution", "Résolution"), ("Aufl�sung", "Auflösung"), ("Resoluci�n", "Resolución"),
       ("S�lectionner", "Sélectionner"), ("Ger�t w�hlen", "Gerät wählen"),
       ("w�hlen", "wählen"), ("Vid�o", "Vidéo"), ("V�deo", "Vídeo"), ("� Plat", "à Plat")]
t = src
t = t.replace("Luminosit� ~ Helligkeit ~ Brillo ~ Luminosit�", "Luminosité ~ Helligkeit ~ Brillo ~ Luminosità")
for a, b in FIX: t = t.replace(a, b)
assert "�" not in t, [l for l in t.split("\r\n") if "�" in l]

def texte(s): return "Texte=" + " ~ ".join([s] * 7) + " ~ "
def edit(text, section, **kv):
    m = re.search(r"(?ms)^\[%s\]\r\n(.*?)(?=^\[|\Z)" % re.escape(section), text)
    assert m, section
    body = m.group(1)
    for k, v in kv.items():
        body, n = re.subn(r"(?m)^%s=[^\r\n]*" % k, ("%s=%s" % (k, v)) if k != "Texte" else texte(v), body, count=1)
        assert n == 1, (section, k)
    return text[:m.start(1)] + body + text[m.end(1):]
for sec, label in [("RESOLUTION_0", "1280 X 720"), ("RESOLUTION_1", "1920 X 1080"), ("RESOLUTION_2", "2560 X 1440"),
                   ("RESOLUTION_3", "3840 X 2160"), ("RESOLUTION_4", "Desktop")]:
    t = edit(t, sec, Texte=label)
t = edit(t, "RENDERER", Texte="Aspect Ratio")
t = edit(t, "RENDERER_0", Texte="16:9 Widescreen", With="190")
t = edit(t, "RENDERER_1", Texte="4:3 Original", With="200")
# DETAILS / DETAILS_0..2 (Level of details Low/Medium/High) are left as in the original menu: bound to the real LOD var
def sec(name, **kv):
    order = ["With", "Height", "Up", "Down", "x", "y", "Texte", "TypeTexte", "Enable", "Nopage", "Selected", "Group", "CheckType", "Function"]
    kv = {**dict(With="0", Height="0", Up="xxx", Down="xxx", Selected="FALSE", Enable="TRUE"), **kv}
    return "[%s]\r\n" % name + "".join("%s=%s\r\n" % (k, kv[k]) for k in order if k in kv) + "\r\n"
LAB = lambda e: "Texte=" + e   # raw Texte line builder (used with texte())
def tx(e, f=None): return texte(e) if f is None else "Texte=" + " ~ ".join(f) + " ~ "
def sec_t(name, texteline, **kv):
    s_ = sec(name, Texte="@@", **kv); return s_.replace("Texte=@@", texteline)
# settings page: five icons, centres evenly spaced at 64/192/320/448/576 (menu is 640 wide)
t = edit(t, "VIDEO_BUTTON", x="138")
t = edit(t, "LANGUAGE_BUTTON", x="264")
t = edit(t, "SOUND_BUTTON", x="410")
t = t.replace("[SOUND_BUTTON]", sec_t("CONTROLS_BUTTON", "Texte=Controls ~ Contrôles ~ Steuerung ~ Controles ~ Controlli ~ xxx ~ xxx ~ ",
    Up="Controls.bmp", Down="ControlsD.bmp", x="29", y="256", TypeTexte="ISIMAGE", Nopage="1", Function="Call(2)") + "[SOUND_BUTTON]", 1)
cheats_btn = sec_t("CHEATS_BUTTON", "Texte=Cheats ~ Cheats ~ Cheats ~ Cheats ~ Cheats ~ xxx ~ xxx ~ ",
    Up="video.bmp", Down="videoD.bmp", x="522", y="256", TypeTexte="ISIMAGE", Nopage="1", Function="Call(9)")
t = t.replace("[BACK_SETTINGS]", cheats_btn + "[BACK_SETTINGS]", 1)
# cheats page (page 9)
page9 = ("//**********************************************************************************\r\n"
         "//********************** PAGE 9 **** CHEATS ****************************************\r\n"
         "//**********************************************************************************\r\n")
page9 += sec_t("PAGE_9", "Texte=xxx ~ xxx ~ xxx ~ xxx ~ xxx ~ xxx ~ xxx ~ ", With="0", Height="0", Up="pc09.bmp", x="0", y="0", TypeTexte="ISNONE", Enable="FALSE", Nopage="-1")
page9 += sec_t("TITLE_CHEATS", "Texte=Cheats ~ Cheats ~ Cheats ~ Cheats ~ Cheats ~ xxx ~ xxx ~ ", x="350", y="50", TypeTexte="ISLABEL", Nopage="9")
page9 += sec_t("EGGS_LABEL", "Texte=Egg Limit ~ Egg Limit ~ Egg Limit ~ Egg Limit ~ Egg Limit ~ xxx ~ xxx ~ ", x="95", y="100", TypeTexte="ISLABEL", Nopage="9")
for i, lab in enumerate(["200 Original", "800 More", "9999 Max"]):
    page9 += sec_t("EGGCAP_%d" % i, texte(lab), With="190", Height="26", x="140", y=str(134 + 30 * i), TypeTexte="ISCHECK", Nopage="9", Group="5", CheckType="0")
page9 += sec_t("BACK_CHEATS", "Texte=Back ~ Retour ~ Zurück ~ Retroceder ~ Indietro ~ xxx ~ xxx ~ ", Up="back.bmp", Down="backD.bmp", x="294", y="411", TypeTexte="ISIMAGE", Nopage="9", Function="Call(1)")
ctl = "Texte=" + " ~ ".join(["Controller"] * 5 + ["xxx", "xxx"]) + " ~ "
t = t.replace("Texte=" + " ~ ".join(["Joystick"] * 5 + ["xxx", "xxx"]) + " ~ ", ctl)
i0 = t.index("[JOY_BOOK]"); i1 = t.index("[JOY_BOOK_LABEL]")
assert "KeyId=P1_start" in t[i0:i1]
t = t[:i0] + t[i0:i1].replace("KeyId=P1_start", "KeyId=Joy_B12") + t[i1:]     # Book gets its own controller slot (needs the exe's xinput build)
t = t.rstrip("\r\n") + "\r\n\r\n" + page9
open(sys.argv[2], "wb").write(t.encode("cp1252"))
print("wrote", sys.argv[2])
