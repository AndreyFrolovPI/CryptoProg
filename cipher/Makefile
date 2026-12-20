TARGET = cipher
CXX = g++
CXXFLAGS = -Wall -Wextra -O2
LDLIBS = -lcryptopp

.PHONY: all clean

all: $(TARGET)

$(TARGET): main.cpp
	$(CXX) $(CXXFLAGS) $< -o $@ $(LDLIBS)

clean:
	rm -f $(TARGET)
