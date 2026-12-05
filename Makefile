.PHONY: all aar aar-all debug release clean

ANDROID_API ?= 26
AAR_OUT := ../app/libs/s5core.aar

all: debug

aar:
	mkdir -p app/libs
	cd core && gomobile bind -v -target=android/arm64,android/arm -androidapi $(ANDROID_API) -ldflags "-s -w" -o $(AAR_OUT) .

aar-all:
	mkdir -p app/libs
	cd core && gomobile bind -v -target=android/arm64,android/arm,android/amd64 -androidapi $(ANDROID_API) -ldflags "-s -w" -o $(AAR_OUT) .

debug: aar
	./gradlew assembleDebug

release: aar
	./gradlew assembleRelease

clean:
	rm -f app/libs/s5core*.aar app/libs/s5core*.jar
	rm -rf app/build

