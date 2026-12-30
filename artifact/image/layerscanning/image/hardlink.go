// Copyright 2026 Google LLC
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//      http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package image

import (
	"errors"
	"io"
	"io/fs"
	"path"
	"path/filepath"
	"slices"
	"strings"

	"archive/tar"

	"github.com/google/osv-scalibr/log"
)

// hardLink is a tar typeflag '1' entry. OCI image layers store hard links as
// typeflag '1' with Linkname set to the target path
// (https://github.com/opencontainers/image-spec/blob/v1.1.1/layer.md). The
// link path must expose the target's bytes as a regular file: package
// extractors skip non-regular directory entries, so treating the link as a
// symlink drops metadata such as Python METADATA.
type hardLink struct {
	vf         *virtualFile
	targetPath string
	layerIndex int
	seq        int
}

// blobSpan is the range of a regular file inside Image.contentBlob.
type blobSpan struct {
	off  int64
	size int64
}

// fileOrigin is where a virtual file was introduced.
type fileOrigin struct {
	layerIndex int
	seq        int
}

// prepareHardLink builds the directory entry for a hard link and records it for
// resolution. The entry is inserted immediately so later layers and whiteouts
// keep their precedence; the bytes are attached in resolveHardLinks.
func (img *Image) prepareHardLink(virtualPath string, header *tar.Header, isWhiteout bool, layerIndex, seq int) (*virtualFile, error) {
	// tar.Header.FileInfo reports ModeSymlink for typeflag '1'. Permission bits
	// alone keep the path a regular file once the target bytes are attached.
	vf := &virtualFile{
		virtualPath: virtualPath,
		isWhiteout:  isWhiteout,
		mode:        fs.FileMode(header.Mode).Perm(),
		modTime:     header.ModTime,
	}
	// A whiteout marker occupies the deleted path. It has no target content.
	if isWhiteout {
		return vf, nil
	}

	target, err := hardLinkTarget(header.Linkname)
	if err != nil {
		return nil, err
	}
	img.hardLinks = append(img.hardLinks, hardLink{
		vf:         vf,
		targetPath: target,
		layerIndex: layerIndex,
		seq:        seq,
	})
	return vf, nil
}

// hardLinkTarget returns the absolute virtual path of a tar hard link target.
// Unlike symlink targets, a relative hard link name is relative to the layer
// root (the tar entry name of the target), not to the link's directory.
func hardLinkTarget(linkname string) (string, error) {
	cleaned := path.Clean(filepath.ToSlash(linkname))
	if cleaned == "" || cleaned == "." {
		return "", errors.New("hard link has an empty target")
	}
	if !path.IsAbs(cleaned) {
		cleaned = path.Join("/", cleaned)
	}
	// path.Clean/Join collapse ".." so the result cannot leave the layer root.
	if !strings.HasPrefix(cleaned, "/") {
		return "", errors.New("hard link target escapes the layer root")
	}
	return cleaned, nil
}

func (img *Image) trackBlob(vf *virtualFile, off, size int64) {
	if vf == nil {
		return
	}
	if img.blobs == nil {
		img.blobs = make(map[*virtualFile]blobSpan)
	}
	img.blobs[vf] = blobSpan{off: off, size: size}
}

func (img *Image) noteOrigin(vf *virtualFile, layerIndex, seq int) {
	if vf == nil {
		return
	}
	if img.origins == nil {
		img.origins = make(map[*virtualFile]fileOrigin)
	}
	img.origins[vf] = fileOrigin{layerIndex: layerIndex, seq: seq}
}

// resolveHardLinks attaches target bytes to each hard link. Layers are unpacked
// newest-first, so a target that lives in an older layer is not in the tree
// when the link entry is first seen. Links are resolved oldest-layer first so
// a link can target another hard link from a lower layer.
//
// Resolution uses the filesystem as of the link:
//   - an earlier entry in the same layer wins, including a whiteout
//   - otherwise the merged filesystem of the previous chain layer is used
//   - a later overwrite or whiteout of the target does not change bytes already
//     linked, and a later whiteout of the link path still hides the link
//     because that path was occupied before older layers were read
func (img *Image) resolveHardLinks() {
	if len(img.hardLinks) == 0 {
		return
	}

	slices.SortStableFunc(img.hardLinks, func(a, b hardLink) int {
		if a.layerIndex != b.layerIndex {
			return a.layerIndex - b.layerIndex
		}
		return a.seq - b.seq
	})

	for _, link := range img.hardLinks {
		target, blocked := img.sameLayerHardLinkTarget(link)
		if !blocked {
			target = img.lowerLayerHardLinkTarget(link)
		}
		if target == nil || !img.materializeHardLink(link.vf, target) {
			log.Warnf("skipping hard link %q -> %q: target is not an existing file in this layer or a lower layer", link.vf.virtualPath, link.targetPath)
			img.abandonHardLink(link)
		}
	}
}

// sameLayerHardLinkTarget reports the target file from an earlier entry in the
// link's own layer. blocked is true when that entry deletes or replaces the
// target (whiteout, directory, or unreadable file) and a lower layer must not
// be consulted. A later entry in the same tar is ignored so the link keeps the
// bytes that existed when it was applied.
func (img *Image) sameLayerHardLinkTarget(link hardLink) (target *virtualFile, blocked bool) {
	layer, ok := img.layerByIndex(link.layerIndex)
	if !ok {
		return nil, true
	}
	node := literalNode(layer.fileNodeTree, link.targetPath)
	if node == nil || node.virtualFile == nil || node.virtualFile == link.vf {
		return nil, false
	}
	vf := node.virtualFile
	origin, hasOrigin := img.origins[vf]
	// Parent directories synthesized while inserting children have no origin.
	// A directory occupying the target path hides lower-layer files.
	if !hasOrigin {
		if vf.IsDir() || vf.isWhiteout {
			return nil, true
		}
		return nil, false
	}
	if origin.layerIndex != link.layerIndex || origin.seq >= link.seq {
		return nil, false
	}
	if !img.readableLinkTarget(vf) {
		return nil, true
	}
	return vf, true
}

// lowerLayerHardLinkTarget returns the target from the merged filesystem of the
// chain layer just below the link. That view includes older layers and excludes
// the link's layer and anything newer, so a later overwrite of the target does
// not change the linked bytes.
func (img *Image) lowerLayerHardLinkTarget(link hardLink) *virtualFile {
	if link.layerIndex <= 0 || link.layerIndex > len(img.chainLayers) {
		return nil
	}
	tree := img.chainLayers[link.layerIndex-1].fileNodeTree
	if tree == nil {
		return nil
	}
	// Follow intermediate symlinks, but not a final symlink: a hard link to a
	// symlink is another name for that symlink.
	vf, err := tree.Get(link.targetPath, false)
	if err != nil || !img.readableLinkTarget(vf) {
		return nil
	}
	return vf
}

func (img *Image) readableLinkTarget(vf *virtualFile) bool {
	if vf == nil || vf.isWhiteout || vf.IsDir() {
		return false
	}
	if vf.targetPath != "" || vf.mode&fs.ModeSymlink != 0 {
		return true
	}
	_, ok := img.blobs[vf]
	return ok && vf.reader != nil
}

// materializeHardLink copies the target's metadata onto dst and gives dst its
// own SectionReader over the same blob range. dst is already inserted in the
// chain layers that should show the link, so updating it in place is enough.
func (img *Image) materializeHardLink(dst, src *virtualFile) bool {
	if dst == nil || src == nil {
		return false
	}
	if src.mode&fs.ModeSymlink != 0 || src.targetPath != "" {
		dst.isWhiteout = false
		dst.targetPath = src.targetPath
		dst.mode = src.mode | fs.ModeSymlink
		dst.size = src.size
		dst.modTime = src.modTime
		dst.reader = nil
		return true
	}
	span, ok := img.blobs[src]
	if !ok || src.reader == nil || img.contentBlob == nil {
		return false
	}
	dst.isWhiteout = false
	dst.targetPath = ""
	dst.mode = src.mode &^ fs.ModeType
	dst.size = span.size
	dst.modTime = src.modTime
	dst.reader = io.NewSectionReader(img.contentBlob, span.off, span.size)
	img.trackBlob(dst, span.off, span.size)
	return true
}

// abandonHardLink removes a hard link that could not be resolved so it does not
// hide a file or whiteout from a lower layer. Chain layers that already contain
// a different node (a newer layer's file or whiteout) are left alone.
func (img *Image) abandonHardLink(link hardLink) {
	if link.vf == nil || link.layerIndex < 0 || link.layerIndex >= len(img.chainLayers) {
		return
	}
	path := link.vf.virtualPath
	if layer, ok := img.layerByIndex(link.layerIndex); ok {
		clearLiteralVirtualFile(layer.fileNodeTree, path, link.vf)
	}

	var replacement *virtualFile
	if link.layerIndex > 0 {
		if node := literalNode(img.chainLayers[link.layerIndex-1].fileNodeTree, path); node != nil {
			replacement = node.virtualFile
		}
	}
	for _, chainLayer := range img.chainLayers[link.layerIndex:] {
		node := literalNode(chainLayer.fileNodeTree, path)
		if node == nil || node.virtualFile != link.vf {
			continue
		}
		node.virtualFile = replacement
	}
}

func (img *Image) layerByIndex(index int) (*Layer, bool) {
	if index < 0 || index >= len(img.chainLayers) {
		return nil, false
	}
	layer, ok := img.chainLayers[index].latestLayer.(*Layer)
	if !ok || layer == nil || layer.fileNodeTree == nil {
		return nil, false
	}
	return layer, true
}

// literalNode walks path segments without resolving symlinks, matching Insert.
func literalNode(root *RootNode, virtualPath string) *Node {
	if root == nil {
		return nil
	}
	cleaned, err := cleanPath(virtualPath)
	if err != nil {
		return nil
	}
	if cleaned == "" {
		return &root.Node
	}
	cursor := &root.Node
	for segment := range strings.SplitSeq(cleaned, divider) {
		next, ok := cursor.children[segment]
		if !ok || next == nil {
			return nil
		}
		cursor = next
	}
	return cursor
}

// clearLiteralVirtualFile drops vf at virtualPath if that node still holds it.
func clearLiteralVirtualFile(root *RootNode, virtualPath string, vf *virtualFile) {
	node := literalNode(root, virtualPath)
	if node != nil && node.virtualFile == vf {
		node.virtualFile = nil
	}
}
