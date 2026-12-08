#include <includes.h>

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

static void DrawMenu() {
    static char testInput[256] = "";
    for (int i = 0; i < 50; i++) {
        ImGui::PushID(i);

        char header[32];
        snprintf(header, sizeof(header), "Header %d", i + 1);

        if (ImGui::CollapsingHeader(header)) {
            for (int j = 0; j < 50; j++) {
                ImGui::PushID(j);

                char node[32];
                snprintf(node, sizeof(node), "TreeNode %d.%d", i + 1, j + 1);

                if (ImGui::TreeNode(node)) {
                    ImGui::Text("Keyboard Test:");
                    ImGui::SetNextItemWidth(-1);
                    ImGui::InputText("##kbtest", testInput, sizeof(testInput));
                    ImGui::TreePop();
                }

                ImGui::PopID();
            }
        }

        ImGui::PopID();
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
    if (ImGui::Begin("Desmo", nullptr, ImGuiWindowFlags_NoSavedSettings)) {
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
