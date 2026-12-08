#include <includes.h>
#include <ScanEngine.hpp>

static void InitImGui() {
    IMGUI_CHECKVERSION();
    ImGui::CreateContext();
    ImGuiIO& io = ImGui::GetIO();
    io.IniFilename = nullptr;
    io.ConfigFlags |= ImGuiConfigFlags_DockingEnable;

    ImGui::StyleColorsDark();
    ImGui::GetStyle().ScaleAllSizes(2.5f);
    ImGui::GetStyle().ScrollbarSize *= 1.25f;

    ImFontConfig cfg;
    cfg.OversampleH = 1;
    cfg.OversampleV = 1;
    cfg.PixelSnapH  = true;

    io.Fonts->AddFontFromFileTTF("/system/fonts/DroidSans.ttf", 30.f, &cfg);

    cfg.MergeMode   = true;
    cfg.GlyphRanges = io.Fonts->GetGlyphRangesJapanese();
    io.Fonts->AddFontFromFileTTF("/system/fonts/NotoSansCJK-Regular.ttc", 30.f, &cfg);
}

struct ScannerRow {
    uintptr_t address;
    scanengine::ValueType type;
    scanengine::RegionType region;
    std::string valueText;
};

static const char* const kTypeLabels[] = {
    "DWORD", "FLOAT", "DOUBLE", "WORD", "BYTE", "QWORD",
};

static const char* const kRegionLabels[] = {
    "ALL memory", "JAVA_HEAP", "C_HEAP", "C_ALLOC", "C_DATA", "C_BSS",
    "PPSSPP", "ANONYMOUS", "JAVA", "STACK", "ASHMEM", "VIDEO",
    "OTHER", "BAD", "CODE_APP", "CODE_SYS",
};

static std::vector<ScannerRow> g_rows;
static bool g_wasRunning = false;
static int g_lastSearchType = -1;
static char g_status[128] = "";
static char g_editBuffer[256] = "";
static char g_editAddressLabel[32] = "";
static char g_editRegionLabel[32] = "";
static int g_editTarget = -1;

static void SetStatus(const char* format, ...) {
    va_list args;
    va_start(args, format);
    vsnprintf(g_status, sizeof(g_status), format, args);
    va_end(args);
}

static const char* RegionLabelText(scanengine::RegionType region) {
    const int index = static_cast<int>(region);
    if (index < 0 || index >= 16) return "OTHER";
    return kRegionLabels[index];
}

static size_t ValueSizeOf(scanengine::ValueType type) {
    switch (type) {
        case scanengine::ValueType::Byte: return 1;
        case scanengine::ValueType::Word: return 2;
        case scanengine::ValueType::Float:
        case scanengine::ValueType::DWord: return 4;
        case scanengine::ValueType::QWord:
        case scanengine::ValueType::Double: return 8;
    }
    return 4;
}

static std::string FormatValueBytes(const uint8_t* bytes, scanengine::ValueType type) {
    char buf[64];
    switch (type) {
        case scanengine::ValueType::Byte: {
            uint8_t v;
            memcpy(&v, bytes, sizeof(v));
            snprintf(buf, sizeof(buf), "%u", static_cast<unsigned>(v));
            break;
        }
        case scanengine::ValueType::Word: {
            int16_t v;
            memcpy(&v, bytes, sizeof(v));
            snprintf(buf, sizeof(buf), "%d", static_cast<int>(v));
            break;
        }
        case scanengine::ValueType::QWord: {
            int64_t v;
            memcpy(&v, bytes, sizeof(v));
            snprintf(buf, sizeof(buf), "%lld", static_cast<long long>(v));
            break;
        }
        case scanengine::ValueType::Float: {
            float v;
            memcpy(&v, bytes, sizeof(v));
            snprintf(buf, sizeof(buf), "%g", static_cast<double>(v));
            break;
        }
        case scanengine::ValueType::Double: {
            double v;
            memcpy(&v, bytes, sizeof(v));
            snprintf(buf, sizeof(buf), "%g", v);
            break;
        }
        case scanengine::ValueType::DWord:
        default: {
            int32_t v;
            memcpy(&v, bytes, sizeof(v));
            snprintf(buf, sizeof(buf), "%d", static_cast<int>(v));
            break;
        }
    }
    return buf;
}

static bool ParseValueToBytes(const char* text, scanengine::ValueType type, uint8_t* out) {
    char* end = nullptr;
    memset(out, 0, 8);
    switch (type) {
        case scanengine::ValueType::Float: {
            float v = strtof(text, &end);
            memcpy(out, &v, sizeof(v));
            break;
        }
        case scanengine::ValueType::Double: {
            double v = strtod(text, &end);
            memcpy(out, &v, sizeof(v));
            break;
        }
        default: {
            long long v = strtoll(text, &end, 10);
            memcpy(out, &v, ValueSizeOf(type));
            break;
        }
    }
    if (end == text) return false;
    while (*end == ' ' || *end == '\t' || *end == '\r' || *end == '\n') ++end;
    return *end == '\0';
}

static void RefreshRows() {
    const size_t count = scanengine::GetResultCount();
    const size_t cap = std::min<size_t>(count, 200);
    std::vector<ResultSnapshot> snapshots(cap);
    const size_t copied = scanengine::CopyResults(snapshots.data(), cap);

    g_rows.clear();
    g_rows.reserve(copied);
    for (size_t i = 0; i < copied; ++i) {
        const ResultSnapshot& snap = snapshots[i];
        g_rows.push_back(ScannerRow{
            snap.address,
            snap.valueType,
            snap.regionType,
            FormatValueBytes(snap.valueBytes, snap.valueType),
        });
    }
}

static void DrawMenu() {
    static char input[256] = "";
    static int typeIndex = 0;
    static int regionIndex = 0;

    const bool running = scanengine::IsRunning();
    if (running) {
        g_wasRunning = true;
    } else if (g_wasRunning) {
        g_wasRunning = false;
        RefreshRows();
    }

    ImGui::SetNextItemWidth(-1);
    ImGui::InputText("##value", input, sizeof(input));

    if (ImGui::BeginCombo("Type", kTypeLabels[typeIndex])) {
        for (int i = 0; i < 6; ++i) {
            if (ImGui::Selectable(kTypeLabels[i], i == typeIndex)) typeIndex = i;
        }
        ImGui::EndCombo();
    }

    if (ImGui::BeginCombo("Region", kRegionLabels[regionIndex])) {
        for (int i = 0; i < 16; ++i) {
            if (ImGui::Selectable(kRegionLabels[i], i == regionIndex)) regionIndex = i;
        }
        ImGui::EndCombo();
    }

    const scanengine::ValueType valueType = static_cast<scanengine::ValueType>(typeIndex);
    const scanengine::RegionType regionType = static_cast<scanengine::RegionType>(regionIndex);
    const float buttonWidth =
        (ImGui::GetContentRegionAvail().x - ImGui::GetStyle().ItemSpacing.x * 2.0f) / 3.0f;

    if (ImGui::Button("Search", ImVec2(buttonWidth, 0.0f))) {
        if (input[0] == '\0') {
            SetStatus("Enter a value first");
        } else if (scanengine::IsRunning()) {
            SetStatus("Busy...");
        } else {
            scanengine::SetRegionFilter(regionType);
            scanengine::ClearResults();
            g_lastSearchType = typeIndex;
            g_rows.clear();
            scanengine::SearchExact(input, valueType);
            SetStatus("Searching %s for %s...", input, kTypeLabels[typeIndex]);
        }
    }

    ImGui::SameLine();
    if (ImGui::Button("Refine", ImVec2(buttonWidth, 0.0f))) {
        if (input[0] == '\0') {
            SetStatus("Enter a value first");
        } else if (scanengine::IsRunning()) {
            SetStatus("Busy...");
        } else if (scanengine::GetResultCount() == 0) {
            SetStatus("Nothing to refine yet - tap Search first");
        } else if (g_lastSearchType != -1 && typeIndex != g_lastSearchType) {
            SetStatus("Type changed - tap Search for %s", kTypeLabels[typeIndex]);
        } else {
            scanengine::SearchExact(input, valueType);
            SetStatus("Refining...");
        }
    }

    ImGui::SameLine();
    if (ImGui::Button("Clear", ImVec2(buttonWidth, 0.0f))) {
        if (scanengine::IsRunning()) {
            scanengine::CancelJob();
            SetStatus("Cancelling...");
        } else {
            scanengine::ClearResults();
            g_rows.clear();
            g_lastSearchType = -1;
            SetStatus("Cleared");
        }
    }

    if (running) {
        char overlay[32];
        const float progress = scanengine::GetProgress();
        snprintf(overlay, sizeof(overlay), "%.0f%%", progress * 100.0f);
        ImGui::ProgressBar(progress, ImVec2(-1.0f, 0.0f), overlay);
    }

    if (g_status[0] != '\0') ImGui::TextUnformatted(g_status);
    ImGui::Text("Results: %zu", scanengine::GetResultCount());

    if (ImGui::BeginTable("ResultsTable", 3,
                          ImGuiTableFlags_Borders | ImGuiTableFlags_RowBg |
                              ImGuiTableFlags_ScrollY,
                          ImVec2(0.0f, 180.0f))) {
        ImGui::TableSetupColumn("Offset", ImGuiTableColumnFlags_WidthStretch, 2.0f);
        ImGui::TableSetupColumn("Value", ImGuiTableColumnFlags_WidthStretch, 1.0f);
        ImGui::TableSetupColumn("Action", ImGuiTableColumnFlags_WidthFixed, 70.0f);
        ImGui::TableHeadersRow();

        for (size_t i = 0; i < g_rows.size(); ++i) {
            ScannerRow& row = g_rows[i];
            ImGui::TableNextRow();

            ImGui::TableSetColumnIndex(0);
            char addressText[32];
            snprintf(addressText, sizeof(addressText), "0x%" PRIxPTR,
                     static_cast<uintptr_t>(row.address));
            ImGui::TextUnformatted(addressText);

            ImGui::TableSetColumnIndex(1);
            ImGui::TextUnformatted(row.valueText.c_str());

            ImGui::TableSetColumnIndex(2);
            ImGui::PushID(static_cast<int>(i));
            if (ImGui::Button("Edit")) {
                g_editTarget = static_cast<int>(i);
                snprintf(g_editBuffer, sizeof(g_editBuffer), "%s", row.valueText.c_str());
                snprintf(g_editAddressLabel, sizeof(g_editAddressLabel), "%s", addressText);
                snprintf(g_editRegionLabel, sizeof(g_editRegionLabel), "%s",
                         RegionLabelText(row.region));
                ImGui::OpenPopup("EditValue");
            }
            if (ImGui::BeginPopup("EditValue")) {
                ImGui::Text("Address: %s", g_editAddressLabel);
                ImGui::Text("Region: %s", g_editRegionLabel);
                ImGui::SetNextItemWidth(-1.0f);
                ImGui::InputText("##editValue", g_editBuffer, sizeof(g_editBuffer));
                if (ImGui::Button("Write")) {
                    if (g_editTarget >= 0 &&
                        static_cast<size_t>(g_editTarget) < g_rows.size()) {
                        ScannerRow& target = g_rows[g_editTarget];
                        uint8_t bytes[8] = {};
                        if (ParseValueToBytes(g_editBuffer, target.type, bytes)) {
                            scanengine::WriteMemory(target.address, bytes,
                                                    ValueSizeOf(target.type));
                            SetStatus("Wrote %s", g_editBuffer);
                            RefreshRows();
                            ImGui::CloseCurrentPopup();
                        } else {
                            SetStatus("Invalid value for this type");
                        }
                    }
                }
                ImGui::SameLine();
                if (ImGui::Button("Cancel")) ImGui::CloseCurrentPopup();
                ImGui::EndPopup();
            }
            ImGui::PopID();
        }

        ImGui::EndTable();
    }

    ImGui::Spacing();
    ImGui::Text("%.3f ms/frame (%.1f FPS)",
        1000.0f / ImGui::GetIO().Framerate,
        ImGui::GetIO().Framerate);
}

EGLBoolean (*orig_eglSwapBuffers)(EGLDisplay, EGLSurface) = nullptr;
EGLBoolean _eglSwapBuffers(EGLDisplay dpy, EGLSurface surface) {
    eglQuerySurface(dpy, surface, EGL_WIDTH,  &glWidth);
    eglQuerySurface(dpy, surface, EGL_HEIGHT, &glHeight);

    if (!setup) {
        InitImGui();
        ImGui::GetIO().DisplaySize = ImVec2((float)glWidth, (float)glHeight);
        ImGui_ImplOpenGL3_Init("#version 300 es");
        setup = true;
    }

    ImGui_ImplOpenGL3_NewFrame();
    ImGui_ImplAndroid_NewFrame(glWidth, glHeight);
    ImGui::NewFrame();

    ImGui::SetNextWindowSize(ImVec2((float)glWidth / 2, (float)glHeight / 2), ImGuiCond_Once);
    if (ImGui::Begin("Memory Scanner", nullptr, ImGuiWindowFlags_NoSavedSettings)) {
        DrawMenu();
    }
    ImGui::End();

    ImGui::Render();
    ImGui_ImplOpenGL3_RenderDrawData(ImGui::GetDrawData());

    static bool s_lastWantTextInput = false;
    bool wantTextInput = ImGui::GetIO().WantTextInput;
    if (wantTextInput != s_lastWantTextInput) {
        s_lastWantTextInput = wantTextInput;
        ShowKeyboard(wantTextInput);
    }

    return orig_eglSwapBuffers(dpy, surface);
}

static void* input_thread(void*) {
    void* egl = DobbySymbolResolver("libEGL.so", "eglSwapBuffers");
    void* inp = DobbySymbolResolver("libinput.so", "_ZN7android13InputConsumer21initializeMotionEventEPNS_11MotionEventEPKNS_12InputMessageE");

    if (egl) DobbyHook(egl, (void*)_eglSwapBuffers, (void**)&orig_eglSwapBuffers);
    if (inp) DobbyHook(inp, (void*)myInput,          (void**)&origInput);

    return nullptr;
}

static void* MainThread(void*) {
    void* handle = dlopen("libil2cpp.so", RTLD_LAZY);
    return nullptr;
}

__attribute__((constructor))
void libmain() {
    pthread_t thread1;
    pthread_create(&thread1, nullptr, MainThread, nullptr);
    pthread_detach(thread1);
}

extern "C" JNIEXPORT jint JNI_OnLoad(JavaVM* vm, void*) {
    jvm = vm;
    LoadDex(imgui_dex, imgui_dex_len);

    pthread_t t;
    pthread_create(&t, nullptr, input_thread, nullptr);
    pthread_detach(t);

  //  HideScreen(true);
    return JNI_VERSION_1_6;
}
